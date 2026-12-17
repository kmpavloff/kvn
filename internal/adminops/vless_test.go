package adminops

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// vlessCluster is an opsCluster reached through the choice of path: a fake
// Tunnel to each agent's admin listener inside VLESS (signed requests
// checked by the real agent) and a fake SSH to its loopback admin API.
type vlessCluster struct {
	*opsCluster
	vaddrs   map[string]string // node ID -> admin listener inside VLESS
	names    map[string]string // node ID -> name
	vdown    map[string]bool   // by name: the VLESS port does not answer
	sshDown  map[string]bool   // by name: SSH does not answer
	old      map[string]bool   // by name: an agent before M3.6 (xray closes the admin name)
	sshCalls map[string]int
	tunnels  []VLESSEndpoint
	// session is the test's session to a server (its loopback API and
	// shell), what SSH gives once logged in.
	session func(ctx context.Context, srv admin.Server) (*Session, error)
}

func newVLESSCluster(t *testing.T, names ...string) *vlessCluster {
	t.Helper()
	c := &vlessCluster{opsCluster: newOpsCluster(t, names...), vaddrs: map[string]string{}, names: map[string]string{},
		vdown: map[string]bool{}, sshDown: map[string]bool{}, old: map[string]bool{}, sshCalls: map[string]int{}}
	for name, ag := range c.agents {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.agent(name).AdminVLESSHandler().ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		id := ag.Identity().NodeID()
		c.vaddrs[id], c.names[id] = srv.Listener.Addr().String(), name
	}
	c.session = c.a.Connect
	c.a.Connect = nil
	c.a.SSHConnect = c.sshConnect(c.a, c.session)
	c.a.Tunnel = func(ctx context.Context, ep VLESSEndpoint) (func(context.Context, string, string) (net.Conn, error), func(), error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.tunnels = append(c.tunnels, ep)
		name := c.names[ep.NodeID]
		ag := c.agents[name]
		if ag == nil || c.vdown[name] {
			return nil, nil, errors.New("reality handshake: connection refused")
		}
		// The node's xray accepts the peer user with the current peering
		// credential only, and Reality with the node's own key.
		v, _ := model.NewView(ag.Replica())
		pub, _ := ag.Identity().Public()
		if v.Peering == nil || v.Peering.VLESSUUID != ep.UUID || ep.PublicKey != pub.RealityPublicKey {
			return nil, nil, errors.New("vless: user not accepted")
		}
		addr := c.vaddrs[ep.NodeID]
		if c.old[name] {
			return func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}, func() {}, nil
		}
		return func(ctx context.Context, network, to string) (net.Conn, error) {
			if to != agentapi.AdminServiceAddr {
				return nil, errors.New("dialed " + to)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}, func() {}, nil
	}
	return c
}

// sshConnect stands in for SSH as root to a server, for admin x: refused
// when the server is down (sshDown) or x's SSH key is not in its
// authorized_keys, or with another host key; then connect gives the
// session.
func (c *vlessCluster) sshConnect(x *Admin, connect func(ctx context.Context, srv admin.Server) (*Session, error)) func(ctx context.Context, srv admin.Server) (*Session, error) {
	return func(ctx context.Context, srv admin.Server) (*Session, error) {
		c.mu.Lock()
		down := c.sshDown[srv.Name]
		c.sshCalls[srv.Name]++
		name := c.names[srv.NodeID]
		c.mu.Unlock()
		if down {
			return nil, errors.New(srv.Name + ": ssh: connection refused")
		}
		if srv.HostKey != c.hostKey {
			return nil, errors.New(srv.Name + ": ssh: host key mismatch")
		}
		signer, _, err := x.Home.ClusterSSH()
		if err != nil {
			return nil, err
		}
		if !c.keyAuthorized(name, signer.PublicKey()) {
			return nil, errors.New(srv.Name + ": ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain")
		}
		srv.Name = name // the test's Connect knows the servers by their names
		return connect(ctx, srv)
	}
}

// exchange gives the node what the home holds, as the exchange between
// nodes would (they do not exchange in these tests).
func (c *vlessCluster) exchange(name string) {
	c.t.Helper()
	rep, _ := c.h.Replica()
	if resp := c.agents[name].Apply(rep.Records()); len(resp.Rejected) > 0 {
		c.t.Fatalf("rejected: %+v", resp.Rejected)
	}
}

func (c *vlessCluster) set(m map[string]bool, name string, v bool) {
	c.mu.Lock()
	m[name] = v
	c.mu.Unlock()
}

func (c *vlessCluster) calls(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sshCalls[name]
}

func mustContain(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Fatalf("log lacks %q:\n%s", w, text)
		}
	}
}

// The path of each session (docs/M3.md, 7.7): inside VLESS first, SSH when
// the node does not serve the admin API there or does not answer, both
// named in the log; a node the home cannot log in to is reached inside
// VLESS and counted like any server.
func TestAdminVLESSPaths(t *testing.T) {
	c := newVLESSCluster(t, "vps1", "vps2", "vps3")
	// vps3 is a node of the records this home cannot log in to.
	if err := c.h.RemoveServer("vps3"); err != nil {
		t.Fatal(err)
	}
	ctx := c.ctx

	// The first command: no peering record yet, so no admin channel
	// inside VLESS; it creates one.
	if _, err := c.a.ClientAdd(ctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "vps3: inside VLESS: the cluster has no peering record yet (and this home cannot log in to it over SSH)",
		"connected: vps1 over SSH (inside VLESS: the cluster has no peering record yet), vps2 over SSH",
		"delivered to 2 of 3 servers", "vps3: not reached")
	c.exchange("vps3") // the nodes exchange records: vps3 gets the peering record

	// Now every server inside VLESS, vps3 too, no SSH.
	before := c.calls("vps1") + c.calls("vps2")
	if _, err := c.a.ClientAdd(ctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "connected: vps1 inside VLESS, vps2 inside VLESS, vps3 inside VLESS", "delivered to 3 of 3 servers")
	if n := c.calls("vps1") + c.calls("vps2"); n != before {
		t.Fatalf("SSH used with the admin channel inside VLESS working (%d calls)", n-before)
	}
	for _, name := range []string{"vps1", "vps2", "vps3"} {
		if v, _ := model.NewView(c.agents[name].Replica()); len(v.Clients) != 2 {
			t.Fatalf("%s has %d clients", name, len(v.Clients))
		}
	}
	for _, ep := range c.tunnels {
		if ep.Port < 443 || ep.SNI != "www.example.com" || ep.Fingerprint != "chrome" || ep.ShortID != "0123456789abcdef" {
			t.Fatalf("endpoint from the node record: %+v", ep)
		}
	}

	// vps2 runs an agent before M3.6: over SSH, with the reason.
	c.set(c.old, "vps2", true)
	if _, err := c.a.ClientList(ctx); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "connected: vps1 inside VLESS, vps2 over SSH (inside VLESS: ", "vps3 inside VLESS")

	// vps2 answers neither way; vps3 not inside VLESS: not reached, the
	// others get the change.
	c.set(c.sshDown, "vps2", true)
	c.set(c.vdown, "vps3", true)
	if _, err := c.a.ClientAdd(ctx, "carol", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "vps2: ssh: connection refused (inside VLESS: ", "vps3: inside VLESS: reality handshake: connection refused",
		"connected: vps1 inside VLESS", "delivered to 1 of 3 servers", "vps2: not reached", "vps3: not reached")

	// server status: the path, and a node not managed here read inside
	// VLESS like any other.
	c.set(c.vdown, "vps3", false)
	c.set(c.sshDown, "vps2", false)
	st, err := c.a.ServerStatus(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ServerStatus{}
	for _, s := range st {
		byName[s.Name] = s
	}
	if s := byName["vps1"]; s.Problem != "" || s.Path != PathVLESS || !s.Managed || s.Health == nil {
		t.Fatalf("vps1: %+v", s)
	}
	if s := byName["vps2"]; s.Problem != "" || s.Path != PathSSH || !s.Managed {
		t.Fatalf("vps2: %+v", s)
	}
	if s := byName["vps3"]; s.Problem != "" || s.Path != PathVLESS || s.Managed || s.Health == nil || s.Health.NodeID != c.node("vps3") {
		t.Fatalf("vps3 (not managed here): %+v", s)
	}
	c.set(c.vdown, "vps3", true)
	st, _ = c.a.ServerStatus(ctx, "vps3")
	if len(st) != 1 || st[0].Problem != "unreachable" || !strings.Contains(st[0].Error, "cannot log in to it over SSH") {
		t.Fatalf("vps3 unreachable: %+v", st)
	}
	c.set(c.vdown, "vps3", false)
	// server set on a node not managed here, inside VLESS.
	if _, err := c.a.ServerSet(ctx, "vps3", "excluded", false); err != nil {
		t.Fatal(err)
	}
	if statusOf(t, c.nodeRec("vps3", "vps3")) != model.NodeExcluded {
		t.Fatal("vps3 did not get its new status")
	}
	c.log.text()

	// Without a tunnel (SSH only): as before M3.6, the node not managed
	// here is not addressed at all.
	tunnel := c.a.Tunnel
	c.a.Tunnel = nil
	if _, err := c.a.ClientList(ctx); err != nil {
		t.Fatal(err)
	}
	text := c.log.text()
	mustContain(t, text, "connected: vps1 over SSH, vps2 over SSH")
	if strings.Contains(text, "vps3") {
		t.Fatalf("vps3 addressed without a tunnel:\n%s", text)
	}
	st, _ = c.a.ServerStatus(ctx, "vps3")
	if len(st) != 1 || st[0].Problem != "not_managed" {
		t.Fatalf("vps3 without a tunnel: %+v", st)
	}
	c.a.Tunnel = tunnel

	// A second admin device (docs/ADMINS.md, 3): its home has no servers
	// and no SSH key; it reaches the nodes of the records inside VLESS only.
	// vps2 (an agent before M3.6) was not put into its invite and is not
	// reached; vps3 (excluded) serves the admin like any node.
	j := newJoiner(t, c, nil)
	pairAndJoin(t, c, j, "Mac")
	c.log.text()
	j.log.text()
	if _, err := j.a.ClientAdd(j.ctx, "dave", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, j.log.text(), "vps2: inside VLESS: ", "(and this home cannot log in to it over SSH)",
		"connected: vps1 inside VLESS, vps3 inside VLESS", "delivered to 2 of 3 servers", "vps2: not reached")
	if info, err := j.a.ClusterState(ctx); err != nil || info.Servers != 3 || info.SSH || info.Root {
		t.Fatalf("the second admin's cluster state: %+v %v", info, err)
	}
	if st, err := j.a.ServerStatus(j.ctx, "vps3"); err != nil || len(st) != 1 || st[0].Path != PathVLESS || st[0].Managed {
		t.Fatalf("vps3 from the second admin: %+v %v", st, err)
	}
}

// The peer credential comes from the current records (docs/M3.md, 7.8):
// after a removal as compromised the next command uses the new one; a home
// that has not seen another admin's new credential yet learns it from a
// server it reaches and tries the others again.
func TestAdminVLESSPeerCredential(t *testing.T) {
	c := newVLESSCluster(t, "vps1", "vps2", "vps3", "vps4")
	if err := c.h.RemoveServer("vps4"); err != nil {
		t.Fatal(err)
	}
	ctx := c.ctx
	if _, err := c.a.ClientAdd(ctx, "alice", Limits{}); err != nil { // creates the peering record
		t.Fatal(err)
	}
	c.exchange("vps4")
	c.log.text()
	peering := func(name string) string {
		v, _ := model.NewView(c.agents[name].Replica())
		return v.Peering.VLESSUUID
	}
	old := peering("vps1")

	// vps2 removed as compromised: a new credential; kvn stays on vps2.
	if _, err := c.a.ServerRemove(ctx, ServerRemoveRequest{Name: "vps2", Compromised: true, KeepFiles: true}); err != nil {
		t.Fatal(err)
	}
	if peering("vps1") == old || peering("vps3") != peering("vps1") || peering("vps4") != peering("vps1") {
		t.Fatal("the new peering record did not reach every other server")
	}
	c.log.text()
	if _, err := c.a.ClientAdd(ctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "connected: vps1 inside VLESS, vps3 inside VLESS, vps4 inside VLESS", "delivered to 3 of 3 servers")
	last := c.tunnels[len(c.tunnels)-1]
	if last.UUID != peering("vps1") {
		t.Fatalf("tunnel with %s, want the new credential", last.UUID)
	}

	// Another admin (the same root key here) renews the credential; vps1
	// and vps4 have it, this home not yet.
	rep, _ := c.h.Replica()
	root, _ := c.h.RootKey()
	other := state.NewReplica(root)
	other.ApplyAll(rep.Records())
	priv, _ := c.h.AdminKey()
	rec, err := admin.Sign(other, priv, model.KindPeering, rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vps1", "vps4"} {
		if resp := c.agents[name].Apply([]state.Record{rec}); len(resp.Rejected) > 0 {
			t.Fatal(resp.Rejected)
		}
	}
	if _, err := c.a.ClientList(ctx); err != nil {
		t.Fatal(err)
	}
	text := c.log.text()
	mustContain(t, text, "vps4: inside VLESS: vless: user not accepted", "the peer credential changed; trying again inside VLESS",
		"connected: vps1 over SSH (inside VLESS: vless: user not accepted), vps3 inside VLESS, vps4 inside VLESS")
	if h, _ := c.h.Replica(); !slices.ContainsFunc(h.Records(), func(r state.Record) bool { return r.Kind == model.KindPeering && string(r.Sig) == string(rec.Sig) }) {
		t.Fatal("the home did not take the new credential")
	}
	// vps3 got it from this home's sync.
	if peering("vps3") != peering("vps1") {
		t.Fatal("vps3 did not get the new credential")
	}
}

// Removal of a server reached inside VLESS: the tombstone goes inside
// VLESS, uninstalling kvn (root on the host) over SSH.
func TestAdminVLESSRemoveUninstallsOverSSH(t *testing.T) {
	c := newVLESSCluster(t, "vps1", "vps2")
	ctx := c.ctx
	if _, err := c.a.ClientAdd(ctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	c.log.text()
	res, err := c.a.ServerRemove(ctx, ServerRemoveRequest{Name: "vps2"})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "connected: vps1 inside VLESS, vps2 inside VLESS")
	c.mu.Lock()
	ran := slices.Clone(c.ran["vps2"])
	c.mu.Unlock()
	if !res.Uninstalled || len(ran) != 1 || ran[0] != uninstallCmd {
		t.Fatalf("uninstall: %+v, ran %q", res, ran)
	}
	if r := c.nodeRec("vps2", "vps2"); !r.Deleted {
		t.Fatal("vps2 did not get its tombstone")
	}
	// The removed node refuses the admin inside VLESS from now on.
	ch := c.a.channel()
	ch.view.Nodes[c.node("vps2")] = &model.Node{Name: "vps2", VLESS: &model.VLESS{Port: 444, SNI: "www.example.com",
		PublicKey: mustReality(t, c, "vps2"), ShortIDs: []string{"0123456789abcdef"}}}
	_, err = c.a.connectVLESS(ctx, admin.Server{Name: "vps2", NodeID: c.node("vps2")}, ch)
	var ae *agentapi.APIError
	if !errors.As(err, &ae) || ae.Code != agentapi.CodeNodeRemoved || ae.Status != http.StatusForbidden {
		t.Fatalf("removed node inside VLESS: %v", err)
	}
}

func mustReality(t *testing.T, c *vlessCluster, name string) string {
	t.Helper()
	pub, err := c.agents[name].Identity().Public()
	if err != nil {
		t.Fatal(err)
	}
	return pub.RealityPublicKey
}
