package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/policy"
	"kvn/internal/state"
	"kvn/internal/store"
)

// nodeReport signs a report of node n carrying usage.
func nodeReport(t *testing.T, key ed25519.PrivateKey, nodeID string, seq int64, usage string) state.NodeReport {
	t.Helper()
	r := state.NodeReport{NodeID: nodeID, Seq: seq, Payload: []byte(`{"time":"2026-12-16T10:00:00Z","usage":[` + usage + `]}`)}
	r.Sign(key)
	return r
}

func payloadOf(t *testing.T, r state.NodeReport) agentapi.ReportPayload {
	t.Helper()
	var p agentapi.ReportPayload
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// The node's own report: its counters of this and the previous month,
// health and versions; seq is the clock in ms, strictly increasing across
// a clock that goes back and an agent restart; a new report only when the
// counters changed, a round passed or one is asked for; its own report
// coming back from a neighbour raises the seq floor and nothing else.
func TestOwnReport(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false))
	h.tick()
	h.xr.traffic("d-1", 100, 300)
	h.clock.Advance(10 * time.Second)
	h.tick()
	// Last month's counter and a neighbour's: only the own ones of the
	// two months are reported.
	self := h.nodeID
	h.a.usage.Add(state.UsageKey{Node: self, Device: "d-1", Period: "2026-11"}, 1, 2)
	h.a.usage.Add(state.UsageKey{Node: self, Device: "d-1", Period: "2026-10"}, 5, 5)
	h.a.usage.Merge(state.UsageKey{Node: "0123456789abcdef", Device: "d-1", Period: "2026-12"}, state.Usage{Up: 7})

	r1 := h.a.ownReport()
	if r1.Seq != h.clock.Now().UnixMilli() || r1.NodeID != self {
		t.Fatalf("seq %d, clock %d", r1.Seq, h.clock.Now().UnixMilli())
	}
	if err := state.CheckReport(r1, h.a.Identity().NodeKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	p := payloadOf(t, r1)
	want := []state.ReportUsage{{Device: "d-1", Period: "2026-11", Up: 1, Down: 2}, {Device: "d-1", Period: "2026-12", Up: 100, Down: 300}}
	if len(p.Usage) != 2 || p.Usage[0] != want[0] || p.Usage[1] != want[1] {
		t.Fatalf("usage %+v", p.Usage)
	}
	if !p.Health.XrayRunning || p.Health.XrayUsers == 0 || !p.Time.Equal(h.clock.Now()) ||
		!peerapi.HasFeature(p.Features, agentapi.FeaturePeers) {
		t.Fatalf("payload %+v", p)
	}
	// Nothing changed: the same report.
	if r := h.a.ownReport(); r.Seq != r1.Seq {
		t.Fatal("new report without a change")
	}
	// New traffic: a new report, with the clock standing still: last+1.
	h.xr.traffic("d-1", 1, 1)
	h.tick()
	r2 := h.a.ownReport()
	if r2.Seq != r1.Seq+1 {
		t.Fatalf("seq %d after %d", r2.Seq, r1.Seq)
	}
	// The clock goes back an hour.
	h.clock.Advance(-time.Hour)
	h.a.rs.force.Store(true)
	r3 := h.a.ownReport()
	if r3.Seq != r2.Seq+1 {
		t.Fatalf("seq %d after %d with the clock back", r3.Seq, r2.Seq)
	}
	// Persisted: after a restart (clock still back) the seq goes on.
	h.stop()
	h.start()
	r4 := h.a.ownReport()
	if r4.Seq != r3.Seq+1 {
		t.Fatalf("seq %d after a restart, last %d", r4.Seq, r3.Seq)
	}
	// Its own earlier report (a restored database) from a neighbour: kept
	// for its seq, its counters not taken; the next report goes above it.
	before := h.total("d-1")
	back := nodeReport(t, h.a.Identity().NodeKey, self, r4.Seq+1000,
		`{"device":"d-1","period":"`+model.Period(h.clock.Now())+`","up":999999,"down":999999}`)
	if n, rej := h.a.AcceptReports([]state.NodeReport{back}); n != 1 || len(rej) != 0 {
		t.Fatalf("own report back: %d %+v", n, rej)
	}
	if h.total("d-1") != before {
		t.Fatal("own counters taken from a report")
	}
	r5 := h.a.ownReport()
	if r5.Seq != back.Seq+1 {
		t.Fatalf("report after its own came back: seq %d, want %d", r5.Seq, back.Seq+1)
	}
	for _, u := range payloadOf(t, r5).Usage {
		if u.Up == 999999 {
			t.Fatal("own report carries the counters of the one that came back")
		}
	}
}

func getReports(t *testing.T, a *Agent) []state.NodeReport {
	t.Helper()
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/reports", nil))
	var resp agentapi.ReportsResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("GET /v1/reports: %d %s", rec.Code, rec.Body.String())
	}
	return resp.Reports
}

// Reports from neighbours: kept only signed by the node they are about,
// newer than what is held; their counters are the author's only; a node
// unknown here or removed is ignored (its merged counters stay); they are
// persisted, survive a restart and kvn-agent reroot.
func TestReportAcceptance(t *testing.T) {
	c := newCluster(t, 4, nil)
	n0, n1, n2, gone := c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[3]
	c.deliver(n0, c.base(n0, n1, n2, gone)...)
	a := n0.a
	k1, k2 := n1.a.Identity().NodeKey, n2.a.Identity().NodeKey
	period := model.Period(time.Now())
	key := func(node string) state.UsageKey { return state.UsageKey{Node: node, Device: "d-1", Period: period} }
	ctr := func(up, down string) string {
		return `{"device":"d-1","period":"` + period + `","up":` + up + `,"down":` + down + `}`
	}

	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, k1, n1.id, 1, ctr("100", "200"))}); n != 1 || len(rej) != 0 {
		t.Fatalf("valid report: %d %+v", n, rej)
	}
	if got := a.Usage().Snapshot()[key(n1.id)]; got != (state.Usage{Up: 100, Down: 200}) {
		t.Fatalf("counters of vps2: %+v", got)
	}
	// A counter naming another node inside vps2's report is vps2's.
	foreign := `{"node":"` + n2.id + `","device":"d-1","period":"` + period + `","up":500,"down":500}`
	if n, _ := a.AcceptReports([]state.NodeReport{nodeReport(t, k1, n1.id, 2, foreign)}); n != 1 {
		t.Fatal("report not kept")
	}
	snap := a.Usage().Snapshot()
	if _, ok := snap[key(n2.id)]; ok || snap[key(n1.id)] != (state.Usage{Up: 500, Down: 500}) {
		t.Fatalf("foreign counter: %+v", snap)
	}
	// A report about vps2 signed by vps3: refused.
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, k2, n1.id, 3, ctr("9999999", "0"))}); n != 0 || len(rej) != 1 || rej[0].ID != n1.id {
		t.Fatalf("forged report: %d %+v", n, rej)
	}
	if r, _ := a.Reports().Get(n1.id); r.Seq != 2 {
		t.Fatalf("held seq %d after a forgery", r.Seq)
	}
	// An older one: ignored.
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, k1, n1.id, 1, ctr("1", "1"))}); n != 0 || len(rej) != 0 {
		t.Fatalf("older report: %d %+v", n, rej)
	}
	// A node it does not know: ignored, not refused.
	stranger := newKey()
	sid := string(state.KeyIDOf(stranger.Public().(ed25519.PublicKey)))
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, stranger, sid, 1, ctr("1", "1"))}); n != 0 || len(rej) != 0 {
		t.Fatalf("unknown node: %d %+v", n, rej)
	}
	// A node removed after its report came: its counters stay, its later
	// reports are ignored and the held one is no longer passed on.
	kg := gone.a.Identity().NodeKey
	if n, _ := a.AcceptReports([]state.NodeReport{nodeReport(t, kg, gone.id, 1, ctr("40", "60"))}); n != 1 {
		t.Fatal("report of vps4")
	}
	c.deliver(n0, c.sign(model.KindNode, gone.id, nil, true))
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, kg, gone.id, 2, ctr("4000", "6000"))}); n != 0 || len(rej) != 0 {
		t.Fatalf("report of a removed node: %d %+v", n, rej)
	}
	if got := a.Usage().Snapshot()[key(gone.id)]; got != (state.Usage{Up: 40, Down: 60}) {
		t.Fatalf("counters of the removed node: %+v", got)
	}
	a.ownReport()
	listed := map[string]int64{}
	for _, r := range getReports(t, a) {
		listed[r.NodeID] = r.Seq
	}
	if len(listed) != 2 || listed[n1.id] != 2 || listed[n0.id] == 0 {
		t.Fatalf("listed reports: %v", listed)
	}
	if d := a.reportDigest(); len(d) != 2 {
		t.Fatalf("digest %v", d)
	}

	// Restart: reports and counters are back.
	reopen := func(st *store.Store) *Agent {
		t.Helper()
		b, err := New(Options{Store: st, XrayAPI: n0.xr, RestartXray: n0.xr.Restart, XrayConfigPath: n0.xr.configPath,
			XrayConfigGID: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := reopen(n0.st)
	if r, ok := b.Reports().Get(n1.id); !ok || r.Seq != 2 {
		t.Fatal("report lost on restart")
	}
	if _, ok := b.Reports().Get(gone.id); !ok {
		t.Fatal("the removed node's report dropped on restart")
	}
	if got := b.Usage().Snapshot()[key(n1.id)]; got != (state.Usage{Up: 500, Down: 500}) {
		t.Fatalf("counters on restart: %+v", got)
	}
	// Reroot keeps them.
	newRoot := newKey()
	if _, err := Reroot(n0.st, filepath.Join(n0.dir, "backup.db"), RerootRequest{
		RootKey: newRoot.Public().(ed25519.PublicKey), Records: rerootRecords(t, b.Replica(), newRoot)}); err != nil {
		t.Fatal(err)
	}
	b = reopen(n0.st)
	if r, ok := b.Reports().Get(n1.id); !ok || r.Seq != 2 || b.Usage().Snapshot()[key(n1.id)].Up != 500 {
		t.Fatal("reports or counters lost on reroot")
	}
}

// quotaRecords: a client with a monthly quota and one device.
func (c *testCluster) quotaRecords(quota uint64) []state.Record {
	return []state.Record{
		c.sign(model.KindPolicy, "p-1", model.Policy{QuotaBytes: quota, Period: model.PeriodMonth}, false),
		c.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientActive}, false),
		c.sign(model.KindDevice, "d-1", device("c-1", time.Now()), false),
	}
}

func (c *testCluster) loadedEverywhere(dev string, nodes ...*clusterNode) bool {
	for _, n := range nodes {
		if !n.xr.hasUser(dev) {
			return false
		}
	}
	return true
}

// countersAgree: every node holds every other node's counters as that
// node counts them, and a report of every node.
func (c *testCluster) countersAgree() bool {
	for _, x := range c.nodes {
		for k, u := range x.a.Usage().Snapshot() {
			if k.Node != x.id {
				continue
			}
			for _, n := range c.nodes {
				if n.a.Usage().Snapshot()[k] != u {
					return false
				}
			}
		}
		for _, n := range c.nodes {
			if _, ok := n.a.Reports().Get(x.id); !ok {
				return false
			}
		}
	}
	return true
}

// The quota counts a client's traffic on every node: 6 MB through each of
// two nodes with a 10 MB quota closes access on both, cutting open
// connections; afterwards every node holds the same counters.
func TestPeerQuotaAcrossNodes(t *testing.T) {
	c := newCluster(t, 2, nil)
	n0, n1 := c.nodes[0], c.nodes[1]
	c.start()
	recs := append(c.base(n0, n1), c.quotaRecords(10_000_000)...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "device loaded on both", func() bool { return c.converged() && c.loadedEverywhere("d-1", n0, n1) })
	n0.xr.traffic("d-1", 0, 6_000_000)
	waitFor(t, 5*time.Second, "vps2 sees the traffic through vps1", func() bool {
		return n1.a.Usage().Total("d-1", model.Period(time.Now())).Down >= 6_000_000
	})
	if !c.loadedEverywhere("d-1", n0, n1) {
		t.Fatal("access closed under the quota")
	}
	// Open connections on both nodes, then 6 MB through vps2.
	if !n0.xr.open("d-1") || !n1.xr.open("d-1") {
		t.Fatal("open")
	}
	n1.xr.connTraffic("d-1", 0, 6_000_000)
	waitFor(t, 5*time.Second, "access closed on both nodes, connections cut", func() bool {
		open0 := n0.xr.connTraffic("d-1", 1, 1) // still active, so its removal cuts it
		open1 := n1.xr.connTraffic("d-1", 1, 1)
		return !open0 && !open1 && !n0.xr.hasUser("d-1") && !n1.xr.hasUser("d-1")
	})
	for _, n := range c.nodes {
		if st := n.a.Status().Devices["d-1"]; st.Allowed || st.Reason != policy.ReasonQuota {
			t.Fatalf("%s: %+v", n.id, st)
		}
	}
	waitFor(t, 5*time.Second, "counters agree", c.countersAgree)
}

// When by its own counters a client crosses the quota, the node sends its
// report at once: with no periodic rounds, the other node closes access
// within moments.
func TestPeerQuotaCrossingSentAtOnce(t *testing.T) {
	c := newCluster(t, 2, func(o *Options) { o.PeerInterval, o.PeerJitter = time.Hour, 0 })
	n0, n1 := c.nodes[0], c.nodes[1]
	c.start()
	recs := append(c.base(n0, n1), c.quotaRecords(10_000_000)...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "device loaded on both", func() bool {
		return c.converged() && c.allInSync() && c.loadedEverywhere("d-1", n0, n1)
	})
	period := model.Period(time.Now())
	n0.xr.traffic("d-1", 0, 6_000_000)
	waitFor(t, 2*time.Second, "vps1 counted", func() bool { return n0.a.Usage().Total("d-1", period).Down >= 6_000_000 })
	if _, err := n0.a.PeerRound(context.Background(), n1.id); err != nil {
		t.Fatal(err)
	}
	if n1.a.Usage().Total("d-1", period).Down < 6_000_000 {
		t.Fatal("round did not bring the counters")
	}
	n1.xr.traffic("d-1", 0, 6_000_000)
	start := time.Now()
	waitFor(t, 2*time.Second, "vps1 closes access on vps2's report", func() bool { return !n0.xr.hasUser("d-1") })
	t.Logf("vps1 closed access %s after the traffic through vps2", time.Since(start).Round(time.Millisecond))
	if n1.xr.hasUser("d-1") {
		t.Fatal("vps2 kept access")
	}
}

// A node cut off from the others sees their counters as they were; once
// the links are back it catches up.
func TestPeerIsolatedNodeStaleCounters(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	recs := append(c.base(n0, n1, n2), c.quotaRecords(0)...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "setup", func() bool { return c.loadedEverywhere("d-1", n0, n1, n2) && c.countersAgree() })
	period := model.Period(time.Now())
	c.net.link(n0.id, n2.id, false)
	c.net.link(n1.id, n2.id, false)
	n0.xr.traffic("d-1", 0, 1_000_000)
	waitFor(t, 3*time.Second, "vps2 sees the traffic", func() bool { return n1.a.Usage().Total("d-1", period).Down >= 1_000_000 })
	never(t, time.Second, "the isolated node saw the traffic", func() bool {
		return n2.a.Usage().Total("d-1", period).Down >= 1_000_000
	})
	if held, _ := n2.a.Reports().Get(n0.id); held.Seq == 0 {
		t.Fatal("no report of vps1 at all")
	} else if cur, _ := n1.a.Reports().Get(n0.id); cur.Seq <= held.Seq {
		t.Fatal("the isolated node's report of vps1 is not older")
	}
	c.net.link(n0.id, n2.id, true)
	c.net.link(n1.id, n2.id, true)
	waitFor(t, 3*time.Second, "the isolated node catches up", func() bool {
		return n2.a.Usage().Total("d-1", period).Down >= 1_000_000 && c.countersAgree() && c.allInSync()
	})
}

// An M3.1 agent (records only) and M3.2 agents work together both ways:
// records converge with everyone, reports go only between the M3.2 agents,
// and no report section is ever sent to or by the M3.1 agent.
func TestPeerMixedVersions(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, old := c.nodes[0], c.nodes[1], c.nodes[2]
	old.a.peerFeat = []string{peerapi.FeatureRecords}
	var mu sync.Mutex
	var leaks []string
	calls := 0
	c.net.inspect = func(from, to, path string, req, resp []byte) {
		if from != old.id && to != old.id {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		for _, b := range [][]byte{req, resp} {
			// Sections, not the features announcement (that is how the
			// old agent's neighbours learn what it understands).
			if strings.Contains(string(b), `"report_digest"`) || strings.Contains(string(b), `"reports":`) ||
				strings.Contains(string(b), `"reports_`) {
				leaks = append(leaks, from+"->"+to+" "+path+": "+string(b))
			}
		}
	}
	c.start()
	recs := append(c.base(n0, n1, old), c.quotaRecords(0)...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "everyone converged and in sync", func() bool {
		return c.converged() && c.allInSync() && c.loadedEverywhere("d-1", n0, n1, old)
	})
	// Admin records through the old agent reach the new ones and back.
	r1 := c.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false)
	c.deliver(old, r1)
	r2 := c.sign(model.KindClient, "c-3", model.Client{Name: "carol", Status: model.ClientActive}, false)
	c.deliver(n0, r2)
	waitFor(t, 3*time.Second, "records both ways", func() bool { return c.converged() && c.allInSync() })

	period := model.Period(time.Now())
	n0.xr.traffic("d-1", 0, 1000)
	old.xr.traffic("d-1", 0, 5000)
	waitFor(t, 3*time.Second, "reports between the new agents", func() bool {
		return n1.a.Usage().Total("d-1", period).Down >= 1000
	})
	waitFor(t, 3*time.Second, "the old agent counted its own traffic", func() bool {
		return old.a.Usage().Total("d-1", period).Down == 5000
	})
	never(t, 500*time.Millisecond, "counters reached the old agent or came from it", func() bool {
		return old.a.Usage().Total("d-1", period).Down != 5000 || n1.a.Usage().Total("d-1", period).Down > 1000
	})
	if len(old.a.Reports().All()) != 0 {
		t.Fatal("the old agent holds reports")
	}
	for _, n := range []*clusterNode{n0, n1} {
		if _, ok := n.a.Reports().Get(old.id); ok {
			t.Fatal("a report of the old agent")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls == 0 {
		t.Fatal("no calls with the old agent seen")
	}
	if len(leaks) > 0 {
		t.Fatalf("report sections with the old agent:\n%s", strings.Join(leaks, "\n"))
	}
}
