package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// joiner is a new device's admin (an empty home) reaching the nodes of a
// vlessCluster inside VLESS, optionally through a middleware in front of
// each node's admin listener (a node that misbehaves).
type joiner struct {
	a    *Admin
	log  *logReporter
	ctx  context.Context
	mu   sync.Mutex
	info map[string]int // /v1/info calls per node name
}

type middleware func(name string, next http.Handler) http.Handler

func newJoiner(t *testing.T, c *vlessCluster, mw middleware) *joiner {
	t.Helper()
	j := &joiner{log: &logReporter{}, info: map[string]int{}}
	j.ctx = WithReporter(context.Background(), j.log)
	addrs := map[string]string{}
	for name, ag := range c.agents {
		var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.agent(name).AdminVLESSHandler().ServeHTTP(w, r)
		})
		if mw != nil {
			h = mw(name, h)
		}
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/info" {
				j.mu.Lock()
				j.info[name]++
				j.mu.Unlock()
			}
			inner.ServeHTTP(w, r)
		})
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		addrs[ag.Identity().NodeID()] = srv.Listener.Addr().String()
	}
	j.a = &Admin{Home: &admin.Home{Dir: t.TempDir()}, Platform: adminlink.PlatformMacOS, JoinPollInterval: 10 * time.Millisecond}
	j.a.Tunnel = func(ctx context.Context, ep VLESSEndpoint) (func(context.Context, string, string) (net.Conn, error), func(), error) {
		c.mu.Lock()
		name := c.names[ep.NodeID]
		ag := c.agents[name]
		down, old := c.vdown[name], c.old[name]
		c.mu.Unlock()
		if ag == nil || down {
			return nil, nil, errors.New("reality handshake: connection refused")
		}
		v, _ := model.NewView(ag.Replica())
		pub, _ := ag.Identity().Public()
		if v.Peering == nil || v.Peering.VLESSUUID != ep.UUID || ep.PublicKey != pub.RealityPublicKey {
			return nil, nil, errors.New("vless: user not accepted")
		}
		addr := addrs[ep.NodeID]
		if old { // an agent before M3.6: xray closes the admin name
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
	return j
}

func (j *joiner) infoCalls(name string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.info[name]
}

// wait runs AdminJoinWait in the background.
func (j *joiner) wait(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := j.a.AdminJoinWait(ctx)
		done <- err
	}()
	return done
}

func waitErr(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the join did not end")
		return nil
	}
}

func codeIs(t *testing.T, err error, code string) {
	t.Helper()
	if CodeOf(err) != code {
		t.Fatalf("got %v (code %q), want %s", err, CodeOf(err), code)
	}
}

// readyCluster is a vlessCluster whose nodes serve the admin inside VLESS
// (the first command created the peering record).
func readyCluster(t *testing.T, names ...string) *vlessCluster {
	t.Helper()
	c := newVLESSCluster(t, names...)
	if _, err := c.a.ClientAdd(c.ctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	c.log.text()
	return c
}

// pairAndJoin makes j an admin of c: an invite, the join, the grant.
func pairAndJoin(t *testing.T, c *vlessCluster, j *joiner, name string) *GrantResult {
	t.Helper()
	p, err := c.a.AdminPair(c.ctx, PairRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ji, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	done := j.wait(j.ctx)
	g, err := c.a.AdminGrant(c.ctx, ji.Request, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, done); err != nil {
		t.Fatalf("join: %v\n%s", err, j.log.text())
	}
	return g
}

// The whole flow (docs/ADMINS.md, 3): the root key invites, the new device
// joins with its own key, the root key grants after checking the request;
// the new device waits, takes the records from a node inside VLESS and
// becomes an admin whose home lists no servers, and reaches every node
// inside VLESS.
func TestAdminJoin(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	ctx := c.ctx

	p, err := c.a.AdminPair(ctx, PairRequest{Name: "Мак"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Nodes) != 3 || p.SSH || !strings.HasPrefix(p.Link, adminlink.InvitePrefix) || p.ExpiresAt.Sub(time.Now()) > time.Hour {
		t.Fatalf("pair: %+v", p)
	}
	if strings.Contains(c.log.text(), p.Link) {
		t.Fatal("the invite link is in the log")
	}
	if l, _ := c.a.AdminPairings(ctx); len(l) != 1 || l[0].PairingID != p.PairingID || l[0].Name != "Мак" {
		t.Fatalf("pairings: %+v", l)
	}
	li, err := InspectAdminInvite(p.Link)
	if err != nil || li.ClusterName != "it" || li.Name != "Мак" || li.Expired || len(li.Nodes) != 3 || li.ClusterID != mustClusterID(t, c) {
		t.Fatalf("inspect link: %+v %v", li, err)
	}

	j := newJoiner(t, c, nil)
	ji, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link}) // the suggested name
	if err != nil {
		t.Fatal(err)
	}
	if ji.Name != "Мак" || ji.Platform != adminlink.PlatformMacOS || ji.Fingerprint != adminlink.Fingerprint(ji.KeyID) || ji.ClusterName != "it" {
		t.Fatalf("join: %+v", ji)
	}
	// Pending, not a home; the same request again (after a restart too).
	if j.a.Home.Initialized() {
		t.Fatal("a pending join is a home")
	}
	b2 := &Admin{Home: &admin.Home{Dir: j.a.Home.Dir}, Tunnel: j.a.Tunnel}
	st, err := b2.ClusterState(ctx)
	if err != nil || st.Initialized || st.Join == nil || st.Join.Request != ji.Request {
		t.Fatalf("cluster state of a pending join: %+v %v", st, err)
	}
	if again, err := b2.AdminJoin(ctx, JoinRequest{Link: p.Link, Name: "other"}); err != nil || again.Request != ji.Request {
		t.Fatalf("join again: %+v %v", again, err)
	}
	if _, err := b2.CreateCluster(ctx, "x"); CodeOf(err) != CodeBusy {
		t.Fatalf("create a cluster while joining: %v", err)
	}

	// The confirmation screen, then the grant after a few refused rounds.
	ri, err := c.a.AdminInspectRequest(ctx, ji.Request)
	if err != nil || !ri.Valid || ri.Name != "Мак" || ri.Fingerprint != ji.Fingerprint || ri.PairingID != p.PairingID || ri.Platform != "macos" {
		t.Fatalf("inspect request: %+v %v", ri, err)
	}
	// The wait, interrupted (the app is closed) and started again by
	// another instance (the app's next start).
	wctx, stop := context.WithCancel(j.ctx)
	done := j.wait(wctx)
	for j.infoCalls("vps1") < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	if err := waitErr(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted wait: %v", err)
	}
	j.a = &Admin{Home: &admin.Home{Dir: j.a.Home.Dir}, Tunnel: j.a.Tunnel, JoinPollInterval: j.a.JoinPollInterval}
	done = j.wait(j.ctx)
	for j.infoCalls("vps1") < 4 {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := j.a.AdminJoinWait(j.ctx); CodeOf(err) != CodeBusy {
		t.Fatalf("a second wait: %v", err)
	}
	// The grant, by the root's home opened again (its invites are kept).
	ra := &Admin{Home: &admin.Home{Dir: c.h.Dir}, Tunnel: c.a.Tunnel, SSHConnect: c.a.SSHConnect}
	g, err := ra.AdminGrant(ctx, ji.Request, "")
	if err != nil {
		t.Fatal(err)
	}
	if g.Key != ji.KeyID || g.Name != "Мак" || g.SSH || g.SSHServers == nil {
		t.Fatalf("grant: %+v", g)
	}
	mustContain(t, c.log.text(), "granting admin access to \"Мак\" (macos)", "delivered to 3 of 3 servers")
	if err := waitErr(t, done); err != nil {
		t.Fatalf("join: %v\n%s", err, j.log.text())
	}
	text := j.log.text()
	mustContain(t, text, "not confirmed yet", "this device is now an admin of network \"it\"")
	if strings.Contains(text, p.Link) || strings.Contains(text, ji.Request) {
		t.Fatal("a link is in the log")
	}

	// The new home: the granted key, the root key in the configuration, no
	// servers, no SSH key, every node counted.
	b := j.a
	if !b.Home.Initialized() || b.Home.JoinPending() {
		t.Fatal("no home after the join")
	}
	info, err := b.ClusterState(ctx)
	if err != nil || info.Root || info.AdminKey != ji.KeyID || info.ID != mustClusterID(t, c) || info.Servers != 3 || info.SSH || info.Clients != 1 || info.Join != nil {
		t.Fatalf("cluster state: %+v %v", info, err)
	}
	if srv, _ := b.Home.Servers(); len(srv) != 0 {
		t.Fatalf("servers: %+v", srv)
	}
	// Everyday commands go to every node inside VLESS.
	if _, err := b.ClientAdd(j.ctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, j.log.text(), "connected: vps1 inside VLESS, vps2 inside VLESS, vps3 inside VLESS", "delivered to 3 of 3 servers")
	if l, _ := c.a.ClientList(ctx); len(l) != 2 {
		t.Fatalf("the root does not see the new client: %+v", l)
	}

	// admin list, on both: names, platforms, who is who.
	for _, x := range []*Admin{c.a, b} {
		l, err := x.AdminList(ctx)
		if err != nil || len(l) != 2 {
			t.Fatalf("admin list: %+v %v", l, err)
		}
		if !l[0].Root || !l[0].SSH || l[0].Self != (x == c.a) {
			t.Fatalf("root entry: %+v", l[0])
		}
		if l[1].ID != ji.KeyID || l[1].Name != "Мак" || l[1].Platform != "macos" || l[1].SSH || l[1].GrantedAt == nil || l[1].Self != (x == b) ||
			l[1].Fingerprint != ji.Fingerprint {
			t.Fatalf("granted entry: %+v", l[1])
		}
	}

	// The invite is used up; pairings lists it no more.
	if l, _ := c.a.AdminPairings(ctx); len(l) != 0 {
		t.Fatalf("pairings after the grant: %+v", l)
	}
	_, err = c.a.AdminGrant(ctx, ji.Request, "")
	codeIs(t, err, CodePairingUsed)
	if ri, _ := c.a.AdminInspectRequest(ctx, ji.Request); ri.Valid || ri.Error != CodePairingUsed {
		t.Fatalf("inspect a used request: %+v", ri)
	}

	// Only the root key invites, grants and names.
	_, err = b.AdminPair(ctx, PairRequest{})
	codeIs(t, err, CodeNotRoot)
	_, err = b.AdminGrant(ctx, ji.Request, "")
	codeIs(t, err, CodeNotRoot)
	_, err = b.AdminRename(ctx, ji.KeyID, "x")
	codeIs(t, err, CodeNotRoot)
	_, err = b.AdminJoin(ctx, JoinRequest{Link: p.Link})
	codeIs(t, err, CodeAlreadyInitialized)

	// Renaming: the root key renames the new key and itself.
	if r, err := c.a.AdminRename(ctx, "Мак", "Mac mini"); err != nil || r.Name != "Mac mini" || r.Platform != "macos" {
		t.Fatalf("rename: %+v %v", r, err)
	}
	c.a.Platform = adminlink.PlatformCLI
	if r, err := c.a.AdminRename(ctx, mustClusterID(t, c), "laptop"); err != nil || r.Name != "laptop" || r.Platform != "cli" || !r.Root {
		t.Fatalf("rename the root: %+v %v", r, err)
	}
	_, err = c.a.AdminRename(ctx, "nobody", "x")
	codeIs(t, err, CodeNotFound)
	if l, _ := b.AdminList(ctx); l[0].Name != "laptop" || l[1].Name != "Mac mini" {
		t.Fatalf("names on the new device: %+v", l)
	}

	// An admin_info record of another author is ignored: the new key
	// describes itself and claims an SSH key. Its record replaces the
	// root's (one record per key, the newest wins): the name is gone, the
	// claim is not taken.
	rep, _ := b.Home.Replica()
	bpriv, _ := b.Home.AdminKey()
	if _, err := admin.Sign(rep, bpriv, model.KindAdminInfo, ji.KeyID, model.AdminDetails{Name: "owner", SSHKey: "ssh-ed25519 AAAA"}, false); err != nil {
		t.Fatal(err)
	}
	if err := b.Home.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ClientList(ctx); err != nil { // delivers it
		t.Fatal(err)
	}
	if r, ok := c.agents["vps1"].Replica().Get(model.KindAdminInfo, ji.KeyID); !ok || r.Author != state.KeyID(ji.KeyID) {
		t.Fatal("the test record did not reach the node")
	}
	for _, x := range []*Admin{c.a, b} {
		if l, err := x.AdminList(ctx); err != nil || l[1].Name != "" || l[1].SSH {
			t.Fatalf("a self-signed admin_info counted: %+v %v", l, err)
		}
	}

	// Revoked: every node refuses the key; the new device hears it as
	// admin_key_refused, not "unreachable".
	// What it signed is re-signed by the root key, but not its admin_info:
	// the root key never vouches for what another key said about keys.
	rv, err := c.a.AdminRevoke(ctx, ji.KeyID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "  re-sign client/", "  drop admin_info/"+ji.KeyID)
	if len(rv.Records) != 2 {
		t.Fatalf("revoke: %+v", rv)
	}
	// The key's own admin_info is gone; the root signed its tombstone
	// (the name stays for the list, no SSH key).
	for _, name := range []string{"vps1", "vps2", "vps3"} {
		if r, ok := c.agents[name].Replica().Get(model.KindAdminInfo, ji.KeyID); !ok || !r.Deleted || r.Author != state.KeyID(mustClusterID(t, c)) || strings.Contains(string(r.Payload), "ssh") {
			t.Fatalf("%s holds admin_info of the revoked key: %+v %s", name, r, r.Payload)
		}
	}
	if l, _ := c.a.ClientList(ctx); len(l) != 2 {
		t.Fatalf("the revoked key's client was not kept: %+v", l)
	}
	_, err = b.ClientList(ctx)
	codeIs(t, err, CodeAdminKeyRefused)
	// A revoked key is never granted again.
	p2, _ := c.a.AdminPair(ctx, PairRequest{})
	forged := requestFor(t, p2.Link, b, "again")
	_, err = c.a.AdminGrant(ctx, forged, "")
	codeIs(t, err, CodeAlreadyRevoked)

	// leave: the home is set aside; the root key needs force.
	aside := b.Home.Dir + ".previous"
	if err := b.AdminLeave(ctx, aside, false); err != nil {
		t.Fatal(err)
	}
	if b.Home.Initialized() {
		t.Fatal("still an admin after leave")
	}
	if a2 := (&Admin{Home: &admin.Home{Dir: aside}}); !a2.Home.Initialized() {
		t.Fatal("the home was not set aside")
	}
	err = c.a.AdminLeave(ctx, c.h.Dir+".previous", false)
	codeIs(t, err, CodeBadRequest)
	if !c.h.Initialized() {
		t.Fatal("the root left without force")
	}
}

func mustClusterID(t *testing.T, c *vlessCluster) string {
	t.Helper()
	cfg, err := c.h.Config()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.ClusterID
}

// requestFor makes a request from invite link with the admin key of home
// x (as if x joined again).
func requestFor(t *testing.T, link string, x *Admin, name string) string {
	t.Helper()
	inv, err := adminlink.ParseInvite(link)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x.Home.AdminKey()
	if err != nil {
		priv, err = x.Home.JoinKey()
	}
	if err != nil {
		t.Fatal(err)
	}
	r := &adminlink.Request{ClusterID: inv.ClusterID(), PairingID: inv.PairingID, AdminKey: priv.Public().(ed25519.PublicKey),
		Platform: adminlink.PlatformCLI, Name: name}
	if err := r.Seal(inv.Secret); err != nil {
		t.Fatal(err)
	}
	s, _ := r.Encode()
	return s
}

// What the root key refuses (docs/ADMINS.md, 6): a request of another
// cluster, with a replaced key, without an invite, from a cancelled or
// expired invite, a second request from a used one; and a key granted
// already.
func TestAdminGrantRefuses(t *testing.T) {
	c := readyCluster(t, "vps1")
	ctx := c.ctx
	p, err := c.a.AdminPair(ctx, PairRequest{})
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := adminlink.ParseInvite(p.Link)
	key := func() ed25519.PublicKey { pub, _, _ := ed25519.GenerateKey(nil); return pub }
	req := func(f func(r *adminlink.Request), secret []byte) string {
		r := &adminlink.Request{ClusterID: inv.ClusterID(), PairingID: inv.PairingID, AdminKey: key(), Platform: "android", Name: "phone"}
		if f != nil {
			f(r)
		}
		if err := r.Seal(secret); err != nil {
			t.Fatal(err)
		}
		s, _ := r.Encode()
		return s
	}
	good := req(nil, inv.Secret)
	for name, x := range map[string]struct {
		link string
		code string
	}{
		"garbage":        {"kvn://r/xyz", CodePairingInvalid},
		"an invite":      {p.Link, CodePairingInvalid},
		"other cluster":  {req(func(r *adminlink.Request) { r.ClusterID = "0011223344556677" }, inv.Secret), CodePairingInvalid},
		"no such invite": {req(func(r *adminlink.Request) { r.PairingID = "01020304" }, inv.Secret), CodePairingInvalid},
		"another secret": {req(nil, adminlink.NewSecret()), CodePairingInvalid},
		"the root key":   {req(func(r *adminlink.Request) { r.AdminKey = inv.RootKey }, inv.Secret), CodePairingInvalid},
		"replaced key": {func() string {
			r, _ := adminlink.ParseRequest(good)
			r.AdminKey = key() // the code is the original's
			s, _ := r.Encode()
			return s
		}(), CodePairingInvalid},
	} {
		_, err := c.a.AdminGrant(ctx, x.link, "")
		if CodeOf(err) != x.code {
			t.Errorf("%s: %v (code %q), want %s", name, err, CodeOf(err), x.code)
		}
	}
	if _, err := c.a.AdminGrant(ctx, good, "bad\nname"); CodeOf(err) != CodeBadRequest {
		t.Fatalf("bad name: %v", err)
	}
	// Nothing was granted by the refused ones.
	if l, _ := c.a.AdminList(ctx); len(l) != 1 {
		t.Fatalf("admins: %+v", l)
	}

	// Granted, with another name; the second request of the invite is
	// refused as used.
	g, err := c.a.AdminGrant(ctx, good, "Kate's phone")
	if err != nil || g.Name != "Kate's phone" || g.Platform != "android" {
		t.Fatalf("grant: %+v %v", g, err)
	}
	_, err = c.a.AdminGrant(ctx, req(nil, inv.Secret), "")
	codeIs(t, err, CodePairingUsed)

	// The same key with a new invite: an admin already.
	p2, _ := c.a.AdminPair(ctx, PairRequest{})
	inv2, _ := adminlink.ParseInvite(p2.Link)
	r, _ := adminlink.ParseRequest(good)
	r.PairingID = inv2.PairingID
	r.Seal(inv2.Secret)
	again, _ := r.Encode()
	_, err = c.a.AdminGrant(ctx, again, "")
	codeIs(t, err, CodeAlreadyAdmin)

	// Cancelled.
	if err := c.a.AdminPairCancel(ctx, p2.PairingID); err != nil {
		t.Fatal(err)
	}
	codeIs(t, c.a.AdminPairCancel(ctx, p2.PairingID), CodeNotFound)
	r.AdminKey = key()
	r.Seal(inv2.Secret)
	cancelled, _ := r.Encode()
	_, err = c.a.AdminGrant(ctx, cancelled, "")
	codeIs(t, err, CodePairingInvalid)

	// Expired (the invite's time passed), on a restarted admin of the home.
	p3, _ := c.a.AdminPair(ctx, PairRequest{TTL: time.Minute})
	inv3, _ := adminlink.ParseInvite(p3.Link)
	a2 := &Admin{Home: c.h, Connect: c.a.Connect}
	list, _ := a2.loadPairings(time.Now())
	for i := range list {
		if list[i].ID == p3.PairingID {
			list[i].ExpiresAt = time.Now().Add(-time.Second)
		}
	}
	a2.savePairings(list)
	r.PairingID, r.AdminKey = inv3.PairingID, key()
	r.Seal(inv3.Secret)
	expired, _ := r.Encode()
	_, err = a2.AdminGrant(ctx, expired, "")
	codeIs(t, err, CodePairingExpired)
	if l, _ := a2.AdminPairings(ctx); len(l) != 0 {
		t.Fatalf("an expired invite listed: %+v", l)
	}

	// Bad invites.
	for name, x := range map[string]PairRequest{"ttl": {TTL: 25 * time.Hour}, "short ttl": {TTL: time.Second}, "name": {Name: " x"}} {
		if _, err := c.a.AdminPair(ctx, x); CodeOf(err) != CodeBadRequest {
			t.Errorf("pair with bad %s: %v", name, err)
		}
	}
}

// AdminPair needs servers that answer inside VLESS.
func TestAdminPairNeedsServers(t *testing.T) {
	h := &admin.Home{Dir: t.TempDir()}
	a := New(h)
	if _, err := a.CreateCluster(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	_, err := a.AdminPair(context.Background(), PairRequest{})
	codeIs(t, err, CodeNoServers)

	// Agents before M3.6 (no admin_vless, reached over a test's
	// connection): agent_too_old.
	c := newOpsCluster(t, "vps1")
	if _, err := c.a.ClientAdd(c.ctx, "x", Limits{}); err != nil {
		t.Fatal(err)
	}
	_, err = c.a.AdminPair(c.ctx, PairRequest{})
	codeIs(t, err, CodeAgentTooOld)
	c.setDown("vps1", true)
	_, err = c.a.AdminPair(c.ctx, PairRequest{})
	codeIs(t, err, CodeServerUnreachable)
}

// The new device against nodes that misbehave (docs/ADMINS.md, 11): one
// hides the records (the grant), one answers as another node; the join
// takes the records from the honest one.
func TestAdminJoinBadNodes(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	ids := map[string]string{}
	for _, n := range []string{"vps1", "vps2", "vps3"} {
		ids[c.node(n)] = n
	}
	p, err := c.a.AdminPair(c.ctx, PairRequest{})
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := adminlink.ParseInvite(p.Link)
	// The first two nodes of the invite misbehave.
	liar, hider := ids[inv.Nodes[0].ID], ids[inv.Nodes[1].ID]
	j := newJoiner(t, c, func(name string, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			switch {
			case name == liar && r.URL.Path == "/v1/info" && rec.Code == http.StatusOK:
				json.NewEncoder(w).Encode(agentapi.Info{NodeID: "0011223344556677"})
				return
			case name == hider && r.URL.Path == "/v1/sync" && rec.Code == http.StatusOK:
				var resp agentapi.SyncResponse
				json.Unmarshal(rec.Body.Bytes(), &resp)
				var kept []state.Record
				for _, x := range resp.Missing {
					if x.Kind != state.KindAdmin {
						kept = append(kept, x)
					}
				}
				resp.Missing = kept
				json.NewEncoder(w).Encode(resp)
				return
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			w.Write(rec.Body.Bytes())
		})
	})
	ji, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.a.AdminGrant(c.ctx, ji.Request, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := j.a.AdminJoinWait(j.ctx); err != nil {
		t.Fatalf("join: %v\n%s", err, j.log.text())
	}
	mustContain(t, j.log.text(), "answered as node 0011223344556677; not using it", "its records hold no grant of this device's key; trying the other servers",
		"records taken from "+inv.Nodes[2].ID)
}

// The join ends with a clear error where waiting is pointless: every node
// says the clock is off, a node is in another cluster now, the invite
// expired; a cancelled join stops its wait.
func TestAdminJoinEnds(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2")
	answer := func(status int, code, msg string) middleware {
		return func(name string, next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]string{"code": code, "error": msg})
			})
		}
	}
	join := func(mw middleware) *joiner {
		t.Helper()
		p, err := c.a.AdminPair(c.ctx, PairRequest{})
		if err != nil {
			t.Fatal(err)
		}
		j := newJoiner(t, c, mw)
		if _, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x"}); err != nil {
			t.Fatal(err)
		}
		return j
	}

	j := join(answer(http.StatusUnauthorized, "unauthorized", "request time is off; check the clocks"))
	_, err := j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodeClockSkew)

	j = join(answer(http.StatusForbidden, "wrong_cluster", "request is for cluster x"))
	_, err = j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodeWrongCluster)

	j = join(answer(http.StatusForbidden, "node_removed", "this node is not in the cluster (removed)"))
	_, err = j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodeServerUnreachable)

	// Not granted (the grant was revoked, or never made): the wait goes on
	// until the invite expires.
	defer func(g time.Duration) { joinGrace = g }(joinGrace)
	joinGrace = 0
	j = join(nil)
	expiring := func() {
		// The invite expires in a moment (as if an hour had passed).
		var js joinState
		j.a.Home.JoinState(&js)
		inv, _ := adminlink.ParseInvite(js.Link)
		inv.ExpiresAt = time.Now().Add(time.Second).Truncate(time.Second).Add(time.Second)
		js.Link, _ = inv.Encode()
		j.a.Home.CancelJoin()
		if _, err := j.a.Home.StartJoin(&js, false); err != nil {
			t.Fatal(err)
		}
	}
	expiring()
	_, err = j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodePairingExpired)
	if j.a.Home.Initialized() {
		t.Fatal("a home without a grant")
	}

	// No node answers at all: server_unreachable at the end.
	c.set(c.vdown, "vps1", true)
	c.set(c.vdown, "vps2", true)
	expiring()
	_, err = j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodeServerUnreachable)
	mustContain(t, j.log.text(), "no answer: reality handshake: connection refused")
	c.set(c.vdown, "vps1", false)
	c.set(c.vdown, "vps2", false)

	// Cancelled while waiting: the wait stops, the keys are gone.
	j = join(nil)
	done := j.wait(j.ctx)
	for j.infoCalls("vps1") < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if err := j.a.AdminJoinCancel(j.ctx); err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
	if j.a.Home.JoinPending() {
		t.Fatal("the join is still pending")
	}
	codeIs(t, j.a.AdminJoinCancel(j.ctx), CodeNotFound)
	_, err = j.a.AdminJoinWait(j.ctx)
	codeIs(t, err, CodeNotFound)

	// Busy with another invite; refused with an expired one; no tunnel.
	j = join(nil)
	p, _ := c.a.AdminPair(c.ctx, PairRequest{})
	_, err = j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x"})
	codeIs(t, err, CodeBusy)
	_, err = j.a.AdminJoin(j.ctx, JoinRequest{Link: "kvn://a/AQ", Name: "x"})
	codeIs(t, err, CodePairingInvalid)
	_, err = (&Admin{Home: &admin.Home{Dir: t.TempDir()}}).AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x"})
	if err == nil || !strings.Contains(err.Error(), "inside VLESS") {
		t.Fatalf("join without a tunnel: %v", err)
	}
	yes := true
	_, err = j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x", SSH: &yes}) // the invite offers no server login
	codeIs(t, err, CodeBadRequest)
	nb := newJoiner(t, c, nil)
	_, err = nb.a.AdminJoin(nb.ctx, JoinRequest{Link: p.Link})
	codeIs(t, err, CodeBadRequest) // no name, none suggested
	inv, _ := adminlink.ParseInvite(p.Link)
	inv.ExpiresAt = time.Now().Add(-time.Minute).Truncate(time.Second)
	old, _ := inv.Encode()
	_, err = nb.a.AdminJoin(nb.ctx, JoinRequest{Link: old, Name: "x"})
	codeIs(t, err, CodePairingExpired)
	if li, _ := InspectAdminInvite(old); !li.Expired {
		t.Fatal("expired invite not marked")
	}
	if bytes.Contains([]byte(nb.log.text()), []byte(old)) {
		t.Fatal("link in the log")
	}
}
