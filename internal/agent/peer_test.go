package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/policy"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/xray"
)

// memNet is an in-memory network between the agents of a test cluster: it
// stands in for the peer-out proxy, xray and VLESS (the transport behind
// Options.PeerTransport), with links that can break and a delay.
type memNet struct {
	mu     sync.Mutex
	agents map[string]*Agent
	down   map[[2]string]bool // from, to
	delay  time.Duration
	// inspect, if set, sees every call that got an answer.
	inspect func(from, to, path string, req, resp []byte)
}

func newMemNet() *memNet { return &memNet{agents: map[string]*Agent{}, down: map[[2]string]bool{}} }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// link sets the link between a and b (both directions).
func (n *memNet) link(a, b string, up bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down[[2]string{a, b}] = !up
	n.down[[2]string{b, a}] = !up
}

func (n *memNet) isDown(from, to string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.down[[2]string{from, to}]
}

func (n *memNet) setDelay(d time.Duration) {
	n.mu.Lock()
	n.delay = d
	n.mu.Unlock()
}

func (n *memNet) transport(from string) http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		to, ok := strings.CutSuffix(req.URL.Hostname(), "."+peerapi.Domain)
		n.mu.Lock()
		target, delay := n.agents[to], n.delay
		n.mu.Unlock()
		if !ok || target == nil || n.isDown(from, to) {
			return nil, errors.New("connection refused")
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		sreq := httptest.NewRequest(req.Method, req.URL.Path, bytes.NewReader(body))
		sreq.Header = req.Header.Clone()
		rec := httptest.NewRecorder()
		target.PeerHandler().ServeHTTP(rec, sreq)
		// The link may have broken while the call was under way: the
		// answer is lost (the neighbour did the work).
		if n.isDown(to, from) {
			return nil, errors.New("connection reset")
		}
		n.mu.Lock()
		inspect := n.inspect
		n.mu.Unlock()
		if inspect != nil {
			inspect(from, to, req.URL.Path, body, rec.Body.Bytes())
		}
		return rec.Result(), nil
	})
}

type clusterNode struct {
	dir    string
	xr     *fakeXray
	st     *store.Store
	a      *Agent
	id     string
	skew   atomic.Int64 // clock offset, ns
	cancel func()
}

func (n *clusterNode) now() time.Time { return time.Now().Add(time.Duration(n.skew.Load())) }

// testCluster is an admin and agents in one process, connected by a
// memNet, each with a fake xray.
type testCluster struct {
	t     *testing.T
	root  ed25519.PublicKey
	priv  ed25519.PrivateKey
	rep   *state.Replica // the admin's copy
	net   *memNet
	nodes []*clusterNode
	opt   func(*Options)
}

func newCluster(t *testing.T, n int, opt func(*Options)) *testCluster {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &testCluster{t: t, root: pub, priv: priv, rep: state.NewReplica(pub), net: newMemNet(), opt: opt}
	for range n {
		c.addNode()
	}
	return c
}

// addNode creates an agent (not running yet: start).
func (c *testCluster) addNode() *clusterNode {
	t := c.t
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := Init(st, c.root)
	if err != nil {
		t.Fatal(err)
	}
	n := &clusterNode{dir: dir, st: st, id: id.NodeID()}
	n.xr = newFakeXray(&fakeClock{t: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}, filepath.Join(dir, "xray.json"))
	o := Options{
		Store: st, XrayAPI: n.xr, RestartXray: n.xr.Restart, XrayConfigPath: n.xr.configPath, XrayConfigGID: -1,
		XrayAPIAddr: "127.0.0.1:10085", ClientAPIAddr: "127.0.0.1:7071", EnrollAPIAddr: "127.0.0.1:7072",
		PeerAPIAddr: "127.0.0.1:7073", PeerProxyAddr: "127.0.0.1:7074",
		PeerTransport: c.net.transport(n.id), PeerInterval: 200 * time.Millisecond, PeerJitter: 50 * time.Millisecond,
		PollInterval: 50 * time.Millisecond, Now: n.now,
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartMinInterval: time.Nanosecond, APIReadyTimeout: time.Second,
	}
	if c.opt != nil {
		c.opt(&o)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	n.a = a
	c.net.mu.Lock()
	c.net.agents[n.id] = a
	c.net.mu.Unlock()
	c.nodes = append(c.nodes, n)
	return n
}

// start runs the agents' loops until the test ends.
func (c *testCluster) start(nodes ...*clusterNode) {
	if len(nodes) == 0 {
		nodes = c.nodes
	}
	for _, n := range nodes {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { n.a.Run(ctx); close(done) }()
		n.cancel = func() { cancel(); <-done }
		c.t.Cleanup(n.cancel)
	}
}

func (c *testCluster) sign(kind, id string, payload any, deleted bool) state.Record {
	c.t.Helper()
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	rec := state.Record{Kind: kind, ID: id, Version: c.rep.Clock.Now(), Deleted: deleted, Payload: body}
	rec.Sign(c.priv)
	if _, err := c.rep.Apply(rec); err != nil {
		c.t.Fatal(err)
	}
	return rec
}

func (c *testCluster) nodeRecord(n *clusterNode, name string) state.Record {
	c.t.Helper()
	pub, err := n.a.Identity().Public()
	if err != nil {
		c.t.Fatal(err)
	}
	return c.sign(model.KindNode, n.id, model.Node{Name: name, Address: "203.0.113.1", NodeKey: pub.NodeKey,
		Status: model.NodeActive, VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: pub.RealityPublicKey, ShortIDs: []string{"0123456789abcdef"}}}, false)
}

// base signs what a provisioned cluster has: cluster settings, peering
// and the node records of nodes.
func (c *testCluster) base(nodes ...*clusterNode) []state.Record {
	recs := []state.Record{
		c.sign(model.KindCluster, c.rep.ClusterID(), model.Cluster{Name: "it"}, false),
		c.sign(model.KindPeering, c.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false),
	}
	for i, n := range nodes {
		recs = append(recs, c.nodeRecord(n, fmt.Sprintf("vps%d", i+1)))
	}
	return recs
}

// deliver is the admin's POST /v1/records to one node.
func (c *testCluster) deliver(n *clusterNode, recs ...state.Record) {
	c.t.Helper()
	if resp := n.a.Apply(recs); len(resp.Rejected) > 0 {
		c.t.Fatalf("rejected: %+v", resp.Rejected)
	}
}

// has reports whether node n holds rec's version.
func has(n *clusterNode, rec state.Record) bool {
	got, ok := n.a.Replica().Get(rec.Kind, rec.ID)
	return ok && got.Version == rec.Version && bytes.Equal(got.Sig, rec.Sig)
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// never fails if cond becomes true within d.
func never(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			t.Fatalf("%s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// converged: every node holds exactly the admin's records.
func (c *testCluster) converged(nodes ...*clusterNode) bool {
	if len(nodes) == 0 {
		nodes = c.nodes
	}
	want := c.rep.Digest()
	for _, n := range nodes {
		got := n.a.Replica().Digest()
		if len(got) != len(want) {
			return false
		}
		for k, s := range want {
			if got[k] != s {
				return false
			}
		}
	}
	return true
}

// allInSync: every node's last round with every neighbour succeeded with
// equal digests.
func (c *testCluster) allInSync(nodes ...*clusterNode) bool {
	if len(nodes) == 0 {
		nodes = c.nodes
	}
	for _, n := range nodes {
		ps := n.a.PeerStatus()
		if len(ps) != len(c.nodes)-1 {
			return false
		}
		for _, p := range ps {
			if !p.InSync || p.Error != "" || p.LastSync.IsZero() {
				return false
			}
		}
	}
	return true
}

func peerOf(n *clusterNode, nodeID string) agentapi.PeerStatus {
	for _, p := range n.a.PeerStatus() {
		if p.NodeID == nodeID {
			return p
		}
	}
	return agentapi.PeerStatus{}
}

// Records the admin writes to one node reach every node; links that break
// and come back, delays and a partition are healed by the rounds; the
// status shows the exchange with each neighbour.
func TestPeerClusterConverges(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	// The provisioner gives each node everything.
	base := c.base(n0, n1, n2)
	for _, n := range c.nodes {
		c.deliver(n, base...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })
	if st := peerOf(n0, n1.id); st.Name != "vps2" {
		t.Fatalf("status of vps2 at vps1: %+v", st)
	}

	// The admin reaches one node only.
	alice := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)
	c.deliver(n0, alice)
	waitFor(t, 3*time.Second, "client through the neighbours", func() bool { return has(n1, alice) && has(n2, alice) })

	// A broken link: node 3 gets the change from node 2.
	c.net.link(n0.id, n2.id, false)
	paused := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientPaused}, false)
	c.deliver(n0, paused)
	waitFor(t, 3*time.Second, "change around a broken link", func() bool { return has(n2, paused) })
	waitFor(t, 3*time.Second, "status of the broken link", func() bool {
		st := peerOf(n0, n2.id)
		return strings.HasPrefix(st.Error, "unreachable") && !st.InSync
	})

	// A partition: node 3 sees nobody.
	c.net.link(n1.id, n2.id, false)
	resumed := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)
	c.deliver(n0, resumed)
	waitFor(t, 3*time.Second, "change to the connected neighbour", func() bool { return has(n1, resumed) })
	never(t, time.Second, "change crossed the partition", func() bool { return has(n2, resumed) })
	if st := peerOf(n2, n0.id); st.Error == "" || st.InSync {
		t.Fatalf("isolated node's status: %+v", st)
	}

	// The partition ends, with slow links: everyone converges.
	c.net.setDelay(100 * time.Millisecond)
	c.net.link(n0.id, n2.id, true)
	c.net.link(n1.id, n2.id, true)
	waitFor(t, 5*time.Second, "convergence after the partition", func() bool { return c.converged() && c.allInSync() })
}

// Records from the admin go to every neighbour at once; records from a
// neighbour are not passed on at once (the next round does).
func TestPeerFanOut(t *testing.T) {
	// No periodic rounds within the test, only the first one with each
	// new neighbour and the fan-outs.
	c := newCluster(t, 3, func(o *Options) { o.PeerInterval, o.PeerJitter = time.Hour, 0 })
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	base := c.base(n0, n1, n2)
	for _, n := range c.nodes {
		c.deliver(n, base...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })

	rec := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)
	start := time.Now()
	c.deliver(n0, rec)
	waitFor(t, 2*time.Second, "fan-out", func() bool { return has(n1, rec) && has(n2, rec) })
	t.Logf("fan-out reached both neighbours in %s", time.Since(start).Round(time.Millisecond))

	// Received from a neighbour (a push to node 2): stays there until a
	// round.
	other := c.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false)
	if resp := n1.a.ApplyFromPeer([]state.Record{other}); resp.Applied != 1 {
		t.Fatalf("push: %+v", resp)
	}
	never(t, 500*time.Millisecond, "a record from a neighbour was passed on at once", func() bool {
		return has(n0, other) || has(n2, other)
	})
	if _, err := n1.a.PeerRound(context.Background(), n2.id); err != nil {
		t.Fatal(err)
	}
	if !has(n2, other) {
		t.Fatal("round did not deliver")
	}
}

// Clock skew: a node whose clock is off by more than 5 minutes can neither
// call nor be called; within the bound it works.
func TestPeerClockSkew(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	n2.skew.Store(int64(10 * time.Minute))
	c.start()
	base := c.base(n0, n1, n2)
	for _, n := range c.nodes {
		c.deliver(n, base...)
	}
	rec := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)
	c.deliver(n0, rec)
	waitFor(t, 3*time.Second, "change between the nodes with good clocks", func() bool { return has(n1, rec) })
	waitFor(t, 3*time.Second, "skew in the status", func() bool {
		return strings.Contains(peerOf(n2, n0.id).Error, "request time is off") &&
			strings.Contains(peerOf(n0, n2.id).Error, "request time is off")
	})
	if has(n2, rec) {
		t.Fatal("a node with a skewed clock got the change")
	}
	n2.skew.Store(int64(4 * time.Minute))
	waitFor(t, 5*time.Second, "convergence within the skew bound", func() bool { return c.converged() && c.allInSync() })
}

// A node added later knows the others from the provisioner; they learn it
// from its own node record in its first sync request, add its outbound
// and exchange with it.
func TestPeerNewNodeIntroduces(t *testing.T) {
	c := newCluster(t, 2, nil)
	n0, n1 := c.nodes[0], c.nodes[1]
	c.start(n0, n1)
	base := c.base(n0, n1)
	c.deliver(n0, base...)
	c.deliver(n1, base...)
	waitFor(t, 5*time.Second, "two nodes", func() bool { return c.converged() && c.allInSync() })

	n2 := c.addNode()
	c.start(n2)
	// What the provisioner sends: the admin's whole copy, with the new
	// node record (not delivered to the others).
	c.nodeRecord(n2, "vps3")
	c.deliver(n2, c.rep.Records()...)
	waitFor(t, 5*time.Second, "convergence with the new node", func() bool { return c.converged() && c.allInSync() })
	for _, n := range []*clusterNode{n0, n1} {
		b, _ := os.ReadFile(n.xr.configPath)
		if !strings.Contains(string(b), xray.PeerOutboundTag(n2.id)) {
			t.Fatalf("no outbound to the new node in %s's xray config", n.id)
		}
	}
}

// Records accepted from neighbours (docs/M3.md, 3.5): no device limit at
// reception, undecodable but validly signed records are kept; the admin
// path keeps the M2 checks. Only admin records start a fan-out. The peer
// user is in xray and its traffic is not accounted.
func TestPeerAcceptanceRules(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindPeering, h.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false),
		h.sign(model.KindPolicy, "p-1", model.Policy{MaxDevices: 1}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", PolicyID: "p-1", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false))
	if !h.a.ps.fanout.Swap(false) {
		t.Fatal("records from the admin do not start a fan-out")
	}
	d2 := h.sign(model.KindDevice, "d-2", device("c-1", now.Add(time.Second)), false)
	if resp := h.a.Apply([]state.Record{d2}); len(resp.Rejected) != 1 {
		t.Fatalf("admin path accepted a device over the limit: %+v", resp)
	}
	if resp := h.a.ApplyFromPeer([]state.Record{d2}); resp.Applied != 1 || len(resp.Rejected) != 0 {
		t.Fatalf("peer path: %+v", resp)
	}
	if h.a.ps.fanout.Load() {
		t.Fatal("records from a neighbour start a fan-out")
	}
	h.tick()
	if st := h.a.Status().Devices["d-2"]; st.Allowed || st.Reason != policy.ReasonDeviceLimit {
		t.Fatalf("device over the limit: %+v", st)
	}

	// A record this version cannot decode (a newer format): kept from a
	// neighbour, rejected from the admin.
	future := h.sign(model.KindDevice, "d-3", map[string]any{"client_id": "c-1", "vless_uuid": "v2:opaque"}, false)
	if resp := h.a.Apply([]state.Record{future}); len(resp.Rejected) != 1 {
		t.Fatalf("admin path accepted an undecodable record: %+v", resp)
	}
	unknown := h.sign("future-kind", "x-1", map[string]any{"a": 1}, false)
	if resp := h.a.ApplyFromPeer([]state.Record{future, unknown}); resp.Applied != 2 {
		t.Fatalf("peer path: %+v", resp)
	}
	// Persisted: a restarted agent still has them.
	h.stop()
	h.start()
	for _, r := range []state.Record{future, unknown} {
		if _, ok := h.a.Replica().Get(r.Kind, r.ID); !ok {
			t.Fatalf("%s/%s lost on restart", r.Kind, r.ID)
		}
	}
	// A forged record is rejected on the peer path too.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged := state.Record{Kind: model.KindClient, ID: "c-1", Version: state.HLC{Wall: now.Add(time.Hour).UnixMilli()},
		Payload: []byte(`{"name":"a","status":"paused"}`)}
	forged.Sign(other)
	if resp := h.a.ApplyFromPeer([]state.Record{forged}); resp.Applied != 0 || len(resp.Rejected) != 1 {
		t.Fatalf("forged record: %+v", resp)
	}

	// The peer user is loaded; its traffic counts for nobody.
	h.tick()
	if !h.xr.hasUser(model.PeerUserID) {
		t.Fatalf("peer user not in xray: %v", h.xr.users)
	}
	restarts := h.xr.restarts
	h.xr.traffic(model.PeerUserID, 1000, 1000)
	h.clock.Advance(10 * time.Second)
	h.tick()
	if got := h.total(model.PeerUserID); got != 0 {
		t.Fatalf("peer user traffic accounted: %d", got)
	}
	if h.xr.restarts != restarts {
		t.Fatal("peer user traffic restarted xray")
	}
	info, _ := h.a.Info()
	if !info.Has(agentapi.FeaturePeers) {
		t.Fatalf("features: %v", info.Features)
	}
}

// peerCall sends a hand-made request to a's peer listener.
func peerCall(t *testing.T, a *Agent, path string, auth *peerapi.Auth, key ed25519.PrivateKey, body []byte) (int, string) {
	t.Helper()
	if key != nil {
		auth.Sign(key, body)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set(peerapi.HeaderAuth, auth.Encode())
	rec := httptest.NewRecorder()
	a.PeerHandler().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		return rec.Code, ""
	}
	var e peerapi.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body %q: %v", rec.Body.String(), err)
	}
	return rec.Code, e.Code
}

// Peer authentication: who may order work from a node.
func TestPeerAuthentication(t *testing.T) {
	c := newCluster(t, 4, nil)
	a, b, gone, stranger := c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[3]
	base := c.base(a, b, gone)
	c.deliver(a, base...)
	// The third node was removed (its tombstone is at a).
	c.deliver(a, c.sign(model.KindNode, gone.id, nil, true))
	cluster := c.rep.ClusterID()
	body, _ := json.Marshal(peerapi.SyncRequest{Digest: state.Digest{}})
	now := a.now()
	auth := func(mod func(*peerapi.Auth)) *peerapi.Auth {
		x := peerapi.NewAuth(peerapi.MethodSync, cluster, b.id, a.id, now)
		if mod != nil {
			mod(x)
		}
		return x
	}
	bKey := b.a.Identity().NodeKey
	otherCluster := string(state.KeyIDOf(newKey().Public().(ed25519.PublicKey)))

	replayed := auth(nil)
	replayed.Sign(bKey, body)
	cases := []struct {
		name string
		path string
		auth *peerapi.Auth
		key  ed25519.PrivateKey
		body []byte
		want string // "" ok
	}{
		{"valid", peerapi.PathSync, auth(nil), bKey, body, ""},
		{"replay, first", peerapi.PathSync, replayed, nil, body, ""},
		{"replay", peerapi.PathSync, replayed, nil, body, peerapi.CodeUnauthorized},
		{"other cluster", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.ClusterID = otherCluster }), bKey, body, peerapi.CodeWrongCluster},
		{"other addressee", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.To = gone.id }), bKey, body, peerapi.CodeWrongNode},
		{"stale", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.Time = now.Add(-6 * time.Minute).UnixMilli() }), bKey, body, peerapi.CodeUnauthorized},
		{"future", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.Time = now.Add(6 * time.Minute).UnixMilli() }), bKey, body, peerapi.CodeUnauthorized},
		{"within skew", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.Time = now.Add(4 * time.Minute).UnixMilli() }), bKey, body, ""},
		{"unknown node", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = stranger.id }), stranger.a.Identity().NodeKey, body, peerapi.CodeUnauthorized},
		{"removed node", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = gone.id }), gone.a.Identity().NodeKey, body, peerapi.CodeUnauthorized},
		{"wrong key", peerapi.PathSync, auth(nil), stranger.a.Identity().NodeKey, body, peerapi.CodeUnauthorized},
		{"self", peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = a.id }), a.a.Identity().NodeKey, body, peerapi.CodeUnauthorized},
		{"method of another path", peerapi.PathPush, auth(nil), bKey, body, peerapi.CodeBadRequest},
	}
	for _, tc := range cases {
		_, code := peerCall(t, a.a, tc.path, tc.auth, tc.key, tc.body)
		if code != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, code, tc.want)
		}
	}
	// The body is covered by the signature.
	x := auth(nil)
	x.Sign(bKey, body)
	if _, code := peerCall(t, a.a, peerapi.PathSync, x, nil, []byte(`{"digest":{"x":{}}}`)); code != peerapi.CodeUnauthorized {
		t.Errorf("changed body: %q", code)
	}
	// Malformed header.
	req := httptest.NewRequest(http.MethodPost, peerapi.PathSync, bytes.NewReader(body))
	req.Header.Set(peerapi.HeaderAuth, "!!")
	rec := httptest.NewRecorder()
	a.a.PeerHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed header: %d", rec.Code)
	}

	// A removed node cannot come back with its old record as introduction.
	intro, _ := json.Marshal(peerapi.SyncRequest{Digest: state.Digest{}, Introduce: []state.Record{base[2+2]}})
	if _, code := peerCall(t, a.a, peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = gone.id }), gone.a.Identity().NodeKey, intro); code != peerapi.CodeUnauthorized {
		t.Errorf("removed node introduced itself: %q", code)
	}
	// An unknown node introduces itself with a record the admin signed...
	sRec := c.nodeRecord(stranger, "vps4")
	intro, _ = json.Marshal(peerapi.SyncRequest{Digest: state.Digest{}, Introduce: []state.Record{sRec}})
	if _, code := peerCall(t, a.a, peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = stranger.id }), stranger.a.Identity().NodeKey, intro); code != "" {
		t.Errorf("introduction: %q", code)
	}
	// ...but not with one signed by anybody else.
	newcomer := c.addNode()
	forged := state.Record{Kind: model.KindNode, ID: newcomer.id, Version: c.rep.Clock.Now(), Payload: sRec.Payload}
	forged.Sign(newKey())
	intro, _ = json.Marshal(peerapi.SyncRequest{Digest: state.Digest{}, Introduce: []state.Record{forged}})
	if _, code := peerCall(t, a.a, peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = newcomer.id }), newcomer.a.Identity().NodeKey, intro); code != peerapi.CodeUnauthorized {
		t.Errorf("forged introduction: %q", code)
	}

	// A neighbour has its own nonce budget.
	var limited bool
	for range peerNoncesPerKey + 1 {
		if _, code := peerCall(t, a.a, peerapi.PathSync, auth(nil), bKey, body); code == peerapi.CodeRateLimited {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("no per-neighbour budget")
	}
	if _, code := peerCall(t, a.a, peerapi.PathSync, auth(func(x *peerapi.Auth) { x.From = stranger.id }), stranger.a.Identity().NodeKey, body); code != "" {
		t.Errorf("another neighbour hit by the first one's budget: %q", code)
	}
}

// A round with a neighbour on another root key (a partial root recovery)
// shows wrong_cluster in the status.
func TestPeerWrongClusterStatus(t *testing.T) {
	c := newCluster(t, 2, nil)
	n0, n1 := c.nodes[0], c.nodes[1]
	base := c.base(n0, n1)
	c.deliver(n0, base...)
	c.deliver(n1, base...)
	if ok, err := n0.a.PeerRound(context.Background(), n1.id); err != nil || !ok {
		t.Fatalf("round: %v, %v", ok, err)
	}
	// n1 moves to a new root (its records re-signed), n0 does not.
	newRoot := newKey()
	recs := rerootRecords(t, n1.a.Replica(), newRoot)
	n1.cancelIf()
	res, err := Reroot(n1.st, filepath.Join(n1.dir, "backup.db"), RerootRequest{RootKey: newRoot.Public().(ed25519.PublicKey), Records: recs})
	if err != nil {
		t.Fatal(err)
	}
	a1, err := New(Options{Store: n1.st, XrayAPI: n1.xr, RestartXray: n1.xr.Restart, XrayConfigPath: n1.xr.configPath,
		XrayConfigGID: -1, PeerTransport: c.net.transport(n1.id), Now: n1.now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	c.net.mu.Lock()
	c.net.agents[n1.id] = a1
	c.net.mu.Unlock()
	_, err = n0.a.PeerRound(context.Background(), n1.id)
	var pe *peerapi.Error
	if !errors.As(err, &pe) || pe.Code != peerapi.CodeWrongCluster {
		t.Fatalf("round with a node of cluster %s: %v", res.ClusterID, err)
	}
}

func (n *clusterNode) cancelIf() {
	if n.cancel != nil {
		n.cancel()
	}
}
