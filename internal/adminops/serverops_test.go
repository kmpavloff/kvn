package adminops

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/state"
	"kvn/internal/store"
)

// opsCluster is an admin home with agents served over HTTP, reached
// through a fake Connect that can make a server unreachable.
type opsCluster struct {
	t      *testing.T
	h      *admin.Home
	a      *Admin
	agents map[string]*agent.Agent
	addrs  map[string]string
	mu     sync.Mutex
	down   map[string]bool
	ran    map[string][]string // commands run on each server (not those on authorized_keys)
	health map[string]func(*agentapi.Health)
	log    *logReporter
	ctx    context.Context
	// sshDir is each server's /root/.ssh, its authorized_keys starting
	// with the home's cluster key; the commands on it run for real there.
	sshDir map[string]string
	// stores and opts make a server's agent again (a root recovery).
	stores  map[string]*store.Store
	opts    map[string]agent.Options
	hostKey string
}

// agent returns name's current agent.
func (c *opsCluster) agent(name string) *agent.Agent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agents[name]
}

func newOpsCluster(t *testing.T, names ...string) *opsCluster {
	t.Helper()
	h := &admin.Home{Dir: t.TempDir()}
	c := &opsCluster{t: t, h: h, a: New(h), agents: map[string]*agent.Agent{}, addrs: map[string]string{},
		down: map[string]bool{}, ran: map[string][]string{}, health: map[string]func(*agentapi.Health){}, log: &logReporter{},
		sshDir: map[string]string{}, stores: map[string]*store.Store{}, opts: map[string]agent.Options{}}
	c.ctx = WithReporter(context.Background(), c.log)
	if _, err := c.a.CreateCluster(c.ctx, "it"); err != nil {
		t.Fatal(err)
	}
	root, _ := h.RootKey()
	priv, _ := h.AdminKey()
	rep, _ := h.Replica()
	hostKey := testHostKey(t)
	c.hostKey = hostKey
	_, clusterLine, _ := h.ClusterSSH()
	for i, name := range names {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "kvn.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		id, err := agent.Init(st, root)
		if err != nil {
			t.Fatal(err)
		}
		opts := agent.Options{Store: st, XrayAPI: nopXray{}, RestartXray: func(context.Context) error { return nil },
			XrayConfigPath: filepath.Join(dir, "xray.json"), XrayConfigGID: -1, AgentVersion: "v-" + name,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		ag, err := agent.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		c.stores[name], c.opts[name] = st, opts
		c.sshDir[name] = filepath.Join(dir, "ssh")
		os.MkdirAll(c.sshDir[name], 0o700)
		if err := os.WriteFile(filepath.Join(c.sshDir[name], "authorized_keys"), append(clusterLine, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		pub, _ := id.Public()
		if _, err := admin.Sign(rep, priv, model.KindNode, id.NodeID(), model.Node{Name: name, Address: "198.51.100.1",
			NodeKey: pub.NodeKey, Status: model.NodeActive, VLESS: &model.VLESS{Port: 443 + i, SNI: "www.example.com",
				Dest: "www.example.com:443", PublicKey: pub.RealityPublicKey, ShortIDs: []string{"0123456789abcdef"}}}, false); err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.agent(name).Handler().ServeHTTP(w, r) }))
		mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
			ag := c.agent(name)
			resp := &agentapi.Health{Time: time.Now().UTC(), XrayRunning: true}
			info, _ := ag.Info()
			resp.Info = info
			resp.Peers = ag.PeerStatus()
			c.mu.Lock()
			f := c.health[name]
			c.mu.Unlock()
			if f != nil {
				f(resp)
			}
			json.NewEncoder(w).Encode(resp)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		c.agents[name], c.addrs[name] = ag, srv.Listener.Addr().String()
		if err := h.PutServer(admin.Server{Name: name, Host: "198.51.100." + string(rune('1'+i)), SSHPort: 22, NodeID: id.NodeID(),
			HostKey: hostKey}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	for _, ag := range c.agents {
		if resp := ag.Apply(rep.Records()); len(resp.Rejected) > 0 {
			t.Fatalf("rejected: %+v", resp.Rejected)
		}
	}
	c.a.Connect = func(ctx context.Context, srv admin.Server) (*Session, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.down[srv.Name] {
			return nil, errors.New(srv.Name + ": connection refused")
		}
		addr := c.addrs[srv.Name]
		return &Session{Server: srv, API: agentapi.NewClient("", func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}), Run: c.shell(srv.Name)}, nil
	}
	return c
}

// shell runs a command on server name as root does over SSH: one on
// root's authorized_keys runs for real on the server's copy (sshDir), any
// other is only recorded.
func (c *opsCluster) shell(name string) func(ctx context.Context, cmd string) (string, error) {
	return func(ctx context.Context, cmd string) (string, error) {
		if !strings.Contains(cmd, "/root/.ssh/authorized_keys") {
			c.mu.Lock()
			c.ran[name] = append(c.ran[name], cmd)
			c.mu.Unlock()
			return "", nil
		}
		return c.keysShell(name, cmd, nil)
	}
}

// keysShell runs a command on root's authorized_keys of server name, with
// the path moved to its sshDir. Anything else in it is refused.
func (c *opsCluster) keysShell(name, cmd string, stdin io.Reader) (string, error) {
	c.mu.Lock()
	dir := c.sshDir[name]
	c.mu.Unlock()
	local := strings.ReplaceAll(cmd, "/root/.ssh", dir)
	for _, bad := range []string{"/root", "systemctl", "rm -rf", "/etc/", "/usr/", "kvn-agent"} {
		if strings.Contains(local, bad) {
			return "", fmt.Errorf("test shell: refusing %q", bad)
		}
	}
	out, err := localShell(context.Background(), local, stdin)
	return out, err
}

// authorizedKeys returns the lines of server name's authorized_keys.
func (c *opsCluster) authorizedKeys(name string) []string {
	c.t.Helper()
	c.mu.Lock()
	dir := c.sshDir[name]
	c.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(dir, "authorized_keys"))
	if err != nil {
		c.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// keyAuthorized reports whether the key of line (an authorized_keys line)
// is authorized for root on server name.
func (c *opsCluster) keyAuthorized(name string, key ssh.PublicKey) bool {
	for _, l := range c.authorizedKeys(name) {
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil && string(pub.Marshal()) == string(key.Marshal()) {
			return true
		}
	}
	return false
}

func localShell(ctx context.Context, cmd string, stdin io.Reader) (string, error) {
	x := exec.CommandContext(ctx, "sh", "-c", cmd)
	var out, errb strings.Builder
	x.Stdout, x.Stderr, x.Stdin = &out, &errb, stdin
	if err := x.Run(); err != nil {
		return out.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func testHostKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func (c *opsCluster) setDown(name string, down bool) {
	c.mu.Lock()
	c.down[name] = down
	c.mu.Unlock()
}

func (c *opsCluster) node(name string) string { return c.agents[name].Identity().NodeID() }

// nodeRec returns name's node record as the agent at holds it.
func (c *opsCluster) nodeRec(at, name string) state.Record {
	r, _ := c.agents[at].Replica().Get(model.KindNode, c.node(name))
	return r
}

func statusOf(t *testing.T, r state.Record) string {
	t.Helper()
	var n model.Node
	if err := json.Unmarshal(r.Payload, &n); err != nil {
		t.Fatal(err)
	}
	return n.Status
}

// server set: statuses and their aliases, the last active server needs
// force, a removed server cannot be set.
func TestServerSet(t *testing.T) {
	c := newOpsCluster(t, "vps1", "vps2")
	info, err := c.a.ServerSet(c.ctx, "vps1", "disabled", false)
	if err != nil || info.Status != model.NodeExcluded {
		t.Fatalf("set excluded: %+v %v", info, err)
	}
	for _, at := range []string{"vps1", "vps2"} {
		if st := statusOf(t, c.nodeRec(at, "vps1")); st != model.NodeExcluded {
			t.Fatalf("%s holds vps1 as %s", at, st)
		}
	}
	// vps2 is now the only active one.
	if _, err := c.a.ServerSet(c.ctx, "vps2", "draining", false); CodeOf(err) != CodeLastServer {
		t.Fatalf("last active: %v", err)
	}
	if info, err := c.a.ServerSet(c.ctx, "vps2", "draining", true); err != nil || info.Status != model.NodeRetiring {
		t.Fatalf("forced: %+v %v", info, err)
	}
	if _, err := c.a.ServerSet(c.ctx, "vps1", "paused", false); CodeOf(err) != CodeBadRequest {
		t.Fatalf("bad status: %v", err)
	}
	if _, err := c.a.ServerSet(c.ctx, "nope", "active", false); CodeOf(err) != CodeNotFound {
		t.Fatalf("unknown: %v", err)
	}
	// By node ID, with vps2 unreachable: delivered to vps1, the rest
	// follows from the exchange.
	c.setDown("vps2", true)
	if _, err := c.a.ServerSet(c.ctx, c.node("vps1"), "active", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.log.text(), "vps2: not reached") {
		t.Fatalf("log: %s", c.log.text())
	}
	c.setDown("vps2", false)
	if _, err := c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps2", KeepFiles: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.a.ServerSet(c.ctx, c.node("vps2"), "active", false); CodeOf(err) != CodeNotFound && CodeOf(err) != CodeNodeRemoved {
		t.Fatalf("set a removed server: %v", err)
	}
}

// server remove: an unreachable server is removed (tombstone with its key
// on the others, a warning, out of the home); a reachable one gets its
// tombstone and is uninstalled; compromised: no key and a new peering
// record that the removed server never gets; the last active server needs
// force.
func TestServerRemove(t *testing.T) {
	c := newOpsCluster(t, "vps1", "vps2", "vps3", "vps4")
	rep, _ := c.h.Replica()
	c.setDown("vps3", true)
	res, err := c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps3"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Uninstalled || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "not reachable") || res.Compromised {
		t.Fatalf("result: %+v", res)
	}
	for _, at := range []string{"vps1", "vps2", "vps4"} {
		r := c.nodeRec(at, "vps3")
		ts, ok := model.DecodeNodeTombstone(r)
		if !ok || ts.Name != "vps3" || ts.Compromised || string(state.KeyIDOf(ts.NodeKey)) != c.node("vps3") {
			t.Fatalf("%s: tombstone %+v", at, ts)
		}
	}
	if list, _ := c.h.Servers(); len(list) != 3 {
		t.Fatalf("home servers: %+v", list)
	}

	// Reachable: its own tombstone, uninstalled.
	res, err = c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps4"})
	if err != nil || !res.Uninstalled || len(res.Warnings) != 0 {
		t.Fatalf("remove vps4: %+v %v", res, err)
	}
	if r := c.nodeRec("vps4", "vps4"); !r.Deleted {
		t.Fatal("vps4 did not get its tombstone")
	}
	if len(c.ran["vps4"]) != 1 || !strings.Contains(c.ran["vps4"][0], "rm -rf /usr/local/lib/kvn /etc/kvn /var/lib/kvn") {
		t.Fatalf("commands on vps4: %v", c.ran["vps4"])
	}

	// Compromised, kept installed.
	oldPeering, _ := c.agents["vps2"].Replica().Get(model.KindPeering, rep.ClusterID())
	if oldPeering.Sig == nil {
		t.Fatal("no peering record yet")
	}
	res, err = c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps2", Compromised: true, KeepFiles: true})
	if err != nil || !res.Compromised || res.Uninstalled {
		t.Fatalf("remove vps2: %+v %v", res, err)
	}
	ts, ok := model.DecodeNodeTombstone(c.nodeRec("vps1", "vps2"))
	if !ok || !ts.Compromised || ts.NodeKey != nil {
		t.Fatalf("compromised tombstone: %+v", ts)
	}
	p1, _ := c.agents["vps1"].Replica().Get(model.KindPeering, rep.ClusterID())
	p2, _ := c.agents["vps2"].Replica().Get(model.KindPeering, rep.ClusterID())
	if p1.Version == oldPeering.Version || p2.Version != oldPeering.Version {
		t.Fatalf("peering: vps1 %v, vps2 %v (old %v)", p1.Version, p2.Version, oldPeering.Version)
	}
	if r := c.nodeRec("vps2", "vps2"); !r.Deleted {
		t.Fatal("vps2 did not get its tombstone")
	}
	if !strings.Contains(c.log.text(), "invite DEVICE --reset") {
		t.Fatalf("no advice: %s", c.log.text())
	}
	// A removed server cannot come back with the same key as compromised:
	// a later removal without --compromised does not weaken it.
	if _, err := c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: c.node("vps2")}); err != nil {
		t.Fatal(err)
	}
	if ts, _ := model.DecodeNodeTombstone(c.nodeRec("vps1", "vps2")); !ts.Compromised {
		t.Fatal("compromised mark lost")
	}

	// vps1 is the last active server.
	if _, err := c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps1"}); CodeOf(err) != CodeLastServer {
		t.Fatalf("last: %v", err)
	}
	if res, err := c.a.ServerRemove(c.ctx, ServerRemoveRequest{Name: "vps1", Force: true, KeepFiles: true}); err != nil || res.Name != "vps1" {
		t.Fatalf("forced: %+v %v", res, err)
	}
	if list, _ := c.h.Servers(); len(list) != 0 {
		t.Fatalf("home servers: %+v", list)
	}
}

// server upgrade: one by one in order, each waited for until its
// neighbours are in sync; stops at the first failure; an unreachable or
// unsynced server stops it too.
func TestServerUpgrade(t *testing.T) {
	c := newOpsCluster(t, "vps1", "vps2", "vps3")
	c.a.AgentBinary = func(string) ([]byte, error) { return []byte("agent"), nil }
	c.a.UpgradeSyncTimeout = 300 * time.Millisecond
	var mu sync.Mutex
	var order []string
	fail := map[string]error{}
	c.a.Upgrade = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, cfg.NodeID)
		if cfg.Progress == nil || cfg.NodeID == "" || cfg.VLESSPort == 0 || cfg.ClusterKey == nil {
			t.Errorf("config: %+v", cfg)
		}
		cfg.Progress(provision.Event{Step: "agent", Status: provision.Done})
		return &provision.Result{}, fail[cfg.NodeID]
	}
	steps := &stepReporter{}
	ctx := WithReporter(context.Background(), steps)
	// Every neighbour in sync after the upgrade.
	inSync := func(h *agentapi.Health) {
		for i := range h.Peers {
			h.Peers[i].InSync, h.Peers[i].LastSync, h.Peers[i].Error = true, h.Time.Add(time.Second), ""
		}
	}
	for _, n := range []string{"vps1", "vps2", "vps3"} {
		c.health[n] = inSync
	}
	// A first network command makes the peering record: the agents then
	// list their neighbours.
	if _, err := c.a.ClientAdd(c.ctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	if len(c.agents["vps1"].PeerStatus()) != 2 {
		t.Fatalf("neighbours: %+v", c.agents["vps1"].PeerStatus())
	}
	res, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{All: true})
	if err != nil || len(res.Upgraded) != 3 || res.Failed != "" {
		t.Fatalf("all: %+v %v", res, err)
	}
	if order[0] != c.node("vps1") || order[1] != c.node("vps2") || order[2] != c.node("vps3") {
		t.Fatalf("order: %v", order)
	}
	if got := steps.count("vps2", "peers", provision.Done); got != 1 {
		t.Fatalf("peers step of vps2: %d (%+v)", got, steps.evs)
	}
	if got := steps.count("vps2", "agent", provision.Done); got != 1 {
		t.Fatalf("agent step of vps2 carries no server: %+v", steps.evs)
	}

	// The second fails: the third is not started.
	order = nil
	fail[c.node("vps2")] = errors.New("boom")
	res, err = c.a.ServerUpgrade(ctx, ServerUpgradeRequest{All: true})
	if err == nil || res.Failed != "vps2" || len(res.Upgraded) != 1 || len(res.NotStarted) != 1 || res.NotStarted[0] != "vps3" ||
		len(order) != 2 || !strings.Contains(err.Error(), "upgrade stopped at vps2") {
		t.Fatalf("failure: %+v %v %v", res, err, order)
	}
	delete(fail, c.node("vps2"))

	// A neighbour never syncs with vps1: it stops there.
	c.mu.Lock()
	c.health["vps1"] = func(h *agentapi.Health) {
		inSync(h)
		h.Peers[0].InSync = false
	}
	c.mu.Unlock()
	res, err = c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps1", "vps3"}})
	if err == nil || res.Failed != "vps1" || res.NotStarted[0] != "vps3" || steps.count("vps1", "peers", provision.Failed) == 0 {
		t.Fatalf("unsynced: %+v %v", res, err)
	}
	// A newer agent on the server: its own code.
	c.mu.Lock()
	c.health["vps1"] = inSync
	c.mu.Unlock()
	fail[c.node("vps1")] = provision.ErrAgentNewer
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps1"}}); CodeOf(err) != CodeAgentNewer {
		t.Fatalf("newer agent: %v", err)
	}
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{}); CodeOf(err) != CodeBadRequest {
		t.Fatalf("no servers named: %v", err)
	}
}

type stepReporter struct {
	mu  sync.Mutex
	evs []provision.Event
}

func (r *stepReporter) Log(string) {}
func (r *stepReporter) Step(ev provision.Event) {
	r.mu.Lock()
	r.evs = append(r.evs, ev)
	r.mu.Unlock()
}
func (r *stepReporter) Download(string, int64, int64) {}
func (r *stepReporter) count(server, step string, st provision.Status) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.evs {
		if e.Server == server && e.Step == step && e.Status == st {
			n++
		}
	}
	return n
}

// Recovery of a server reached later (docs/M3.md 7.6): what changed in
// the old cluster since the first recovery is re-signed, unless the new
// cluster changed the record since; what was carried already is not.
func TestResignChanged(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	old := state.NewReplica(oldPub)
	signOld := func(kind, id, payload string) {
		r := state.Record{Kind: kind, ID: id, Version: old.Clock.Now(), Payload: []byte(payload)}
		r.Sign(oldPriv)
		if _, err := old.Apply(r); err != nil {
			t.Fatal(err)
		}
	}
	signOld(model.KindClient, "c-1", `{"name":"a","status":"active"}`)
	signOld(model.KindClient, "c-2", `{"name":"b","status":"active"}`)
	signOld(model.KindClient, "c-3", `{"name":"c","status":"active"}`)
	newRep := state.NewReplica(newPub)
	var st recoveryState
	if n, err := resignChanged(old, nil, newRep, newPriv, &st); err != nil || n != 3 {
		t.Fatalf("first recovery: %d %v", n, err)
	}
	prev := map[string]state.Record{}
	for _, r := range old.Records() {
		prev[r.Kind+"/"+r.ID] = r
	}
	// The new cluster pauses c-2; the old cluster (on a server reached
	// later) changed c-2 and c-3.
	r := state.Record{Kind: model.KindClient, ID: "c-2", Version: newRep.Clock.Now(), Payload: []byte(`{"name":"b","status":"paused"}`)}
	r.Sign(newPriv)
	newRep.Apply(r)
	signOld(model.KindClient, "c-2", `{"name":"b2","status":"active"}`)
	signOld(model.KindClient, "c-3", `{"name":"c2","status":"active"}`)
	if n, err := resignChanged(old, prev, newRep, newPriv, &st); err != nil || n != 1 {
		t.Fatalf("later server: %d %v", n, err)
	}
	get := func(id string) string { r, _ := newRep.Get(model.KindClient, id); return string(r.Payload) }
	if !strings.Contains(get("c-2"), "paused") || !strings.Contains(get("c-3"), "c2") || !strings.Contains(get("c-1"), `"a"`) {
		t.Fatalf("records: %s %s %s", get("c-1"), get("c-2"), get("c-3"))
	}
}
