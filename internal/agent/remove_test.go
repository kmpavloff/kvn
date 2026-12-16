package agent

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/state"
)

// removeRecord is the admin's tombstone of node n (server remove,
// docs/M3.md 7.3): with its key, or as compromised (no key).
func (c *testCluster) removeRecord(n *clusterNode, name string, compromised bool) state.Record {
	c.t.Helper()
	ts := model.NodeTombstone{Name: name}
	if compromised {
		ts.Compromised = true
	} else {
		ts.NodeKey = n.a.Identity().NodeKey.Public().(ed25519.PublicKey)
	}
	return c.sign(model.KindNode, n.id, ts, true)
}

// A removed node's reports and enrollment observations stay verifiable by
// the key in its tombstone: taken, passed on and listed as before, also
// after a restart. A node removed as compromised loses its report, its
// counters and its observations, on the spot and on restart, and nothing
// of it is taken again (ignored, not refused).
func TestRemovedNodeKeepsKey(t *testing.T) {
	c := newCluster(t, 4, nil)
	n0, n1, gone, bad := c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[3]
	inv, _ := c.inviteRecords("d-1")
	c.deliver(n0, append(c.base(n0, n1, gone, bad), inv...)...)
	a := n0.a
	period := model.Period(time.Now())
	ctr := func(up string) string { return `{"device":"d-1","period":"` + period + `","up":` + up + `,"down":0}` }
	key := func(node string) state.UsageKey { return state.UsageKey{Node: node, Device: "d-1", Period: period} }
	kg, kb := gone.a.Identity().NodeKey, bad.a.Identity().NodeKey
	invRef := inviteOf(t, c, "d-1")
	for _, x := range []struct {
		n *clusterNode
		k ed25519.PrivateKey
	}{{gone, kg}, {bad, kb}} {
		if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, x.k, x.n.id, 1, ctr("100"))}); n != 1 || len(rej) != 0 {
			t.Fatalf("report: %d %+v", n, rej)
		}
	}
	obsGone := obsAt(kg, "d-1", newKey().Public().(ed25519.PublicKey), invRef, time.Now().Add(-time.Minute))
	obsBad := obsAt(kb, "d-1", newKey().Public().(ed25519.PublicKey), invRef, time.Now())
	if n, rej := a.AcceptObs([]state.EnrollObs{obsGone, obsBad}); n != 2 || len(rej) != 0 {
		t.Fatalf("observations: %d %+v", n, rej)
	}

	c.deliver(n0, c.removeRecord(gone, "vps3", false), c.removeRecord(bad, "vps4", true))
	// The removed node: still a key, everything flows.
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, kg, gone.id, 2, ctr("300"))}); n != 1 || len(rej) != 0 {
		t.Fatalf("report of a removed node: %d %+v", n, rej)
	}
	if got := a.Usage().Snapshot()[key(gone.id)]; got.Up != 300 {
		t.Fatalf("counters of the removed node: %+v", got)
	}
	if d := a.reportDigest(); d[gone.id] != 2 {
		t.Fatalf("report digest %v", d)
	}
	hasObs := func(ag *Agent, id string) bool {
		for _, x := range ag.obsDigest() {
			if x == id {
				return true
			}
		}
		return false
	}
	if !hasObs(a, obsGone.ID()) {
		t.Fatal("observation of the removed node not passed on")
	}
	// A forgery in its name is still refused.
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, kb, gone.id, 3, ctr("999"))}); n != 0 || len(rej) != 1 {
		t.Fatalf("forged report of the removed node: %d %+v", n, rej)
	}
	// The compromised node: nothing left, nothing taken.
	if _, ok := a.Reports().Get(bad.id); ok || a.Usage().HasNode(bad.id) {
		t.Fatal("data of the compromised node kept")
	}
	if hasObs(a, obsBad.ID()) || len(a.Obs("d-1")) != 1 {
		t.Fatalf("observations after the compromised removal: %d", len(a.Obs("d-1")))
	}
	if n, rej := a.AcceptReports([]state.NodeReport{nodeReport(t, kb, bad.id, 5, ctr("7"))}); n != 0 || len(rej) != 0 {
		t.Fatalf("report of the compromised node: %d %+v", n, rej)
	}
	obsBad2 := obsAt(kb, "d-1", newKey().Public().(ed25519.PublicKey), invRef, time.Now().Add(-time.Hour))
	if n, rej := a.AcceptObs([]state.EnrollObs{obsBad2}); n != 0 || len(rej) != 0 {
		t.Fatalf("observation of the compromised node: %d %+v", n, rej)
	}

	// Restart: the same.
	b, err := New(Options{Store: n0.st, XrayAPI: n0.xr, RestartXray: n0.xr.Restart, XrayConfigPath: n0.xr.configPath,
		XrayConfigGID: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := b.Reports().Get(gone.id); !ok || r.Seq != 2 || b.Usage().Snapshot()[key(gone.id)].Up != 300 {
		t.Fatal("removed node's report or counters lost on restart")
	}
	if _, ok := b.Reports().Get(bad.id); ok || b.Usage().HasNode(bad.id) || len(b.Obs("d-1")) != 1 {
		t.Fatal("compromised node's data back after a restart")
	}

	// Data of a compromised node stored before this agent knew of it
	// (an agent before M3.5 kept it) is dropped on start.
	c.deliver(n1, append(c.base(n0, n1, gone, bad), inv...)...)
	if n, _ := n1.a.AcceptReports([]state.NodeReport{nodeReport(t, kb, bad.id, 1, ctr("50"))}); n != 1 {
		t.Fatal("report before the removal")
	}
	n1.a.rep.Apply(c.removeRecord(bad, "vps4", true)) // straight into the replica: no purge yet
	n1.a.opt.Store.ReplaceRecords(n1.a.rep.Records(), nil)
	b1, err := New(Options{Store: n1.st, XrayAPI: n1.xr, RestartXray: n1.xr.Restart, XrayConfigPath: n1.xr.configPath,
		XrayConfigGID: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b1.Reports().Get(bad.id); ok || b1.Usage().HasNode(bad.id) {
		t.Fatal("compromised node's data not dropped on start")
	}
	if !hasFeature(b1, agentapi.FeatureNodeRemoval) {
		t.Fatal("node_removal not announced")
	}
}

func hasFeature(a *Agent, f string) bool {
	info, _ := a.Info()
	return info.Has(f)
}

// Removing a node in a running cluster (docs/M3.md 7.3): the admin reaches
// one node while the removed one is down; the tombstone reaches the other
// node, both drop it from their neighbours, keep counting its traffic and
// keep serving an app that enrolled through it. The removed node comes
// back, calls a neighbour, is told it was removed and stops serving. Then
// a node is removed as compromised with a new peering record: the last
// one drops its counters, report and observations and refuses its calls.
func TestPeerRemoveNode(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	inv, tok := c.inviteRecords("d-1")
	recs := append(c.base(n0, n1, n2), inv...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })
	appKey := newKey()
	if code, e := c.enroll(n2, "d-1", tok, appKey); code != 200 {
		t.Fatalf("enroll through vps3: %d %s", code, e)
	}
	waitFor(t, 5*time.Second, "device loaded on vps3", func() bool { return n2.xr.hasUser("d-1") })
	n2.xr.traffic("d-1", 0, 4_000_000)
	period := model.Period(time.Now())
	k2 := state.UsageKey{Node: n2.id, Device: "d-1", Period: period}
	waitFor(t, 5*time.Second, "vps1 and vps2 hold vps3's counter and observation", func() bool {
		return n0.a.Usage().Snapshot()[k2].Down == 4_000_000 && n1.a.Usage().Snapshot()[k2].Down == 4_000_000 &&
			len(n0.a.Obs("d-1")) == 1 && len(n1.a.Obs("d-1")) == 1
	})

	// vps3 is down; the admin reaches vps1 only.
	n2.cancel()
	c.net.link(n2.id, n0.id, false)
	c.net.link(n2.id, n1.id, false)
	c.deliver(n0, c.removeRecord(n2, "vps3", false))
	waitFor(t, 5*time.Second, "vps2 gets the removal", func() bool { return c.converged(n0, n1) })
	waitFor(t, 5*time.Second, "vps3 no longer a neighbour", func() bool {
		return len(n0.a.PeerStatus()) == 1 && len(n1.a.PeerStatus()) == 1
	})
	for _, n := range []*clusterNode{n0, n1} {
		if n.a.Usage().Total("d-1", period).Down != 4_000_000 {
			t.Fatalf("%s: the removed node's traffic does not count", n.id)
		}
		if code, e := c.profile(n, "d-1", appKey); code != 200 {
			t.Fatalf("%s: app enrolled through the removed node: %d %s", n.id, code, e)
		}
		if !hasObsID(n.a, n.a.Obs("d-1")[0].ID()) {
			t.Fatalf("%s: observation of the removed node not exchanged", n.id)
		}
	}
	waitFor(t, 5*time.Second, "vps1 and vps2 in sync", func() bool {
		for _, n := range []*clusterNode{n0, n1} {
			ps := n.a.PeerStatus()
			if len(ps) != 1 || !ps[0].InSync {
				return false
			}
		}
		return true
	})

	inbound := func(n *clusterNode) bool {
		var cfg map[string]any
		b, _ := os.ReadFile(n.xr.configPath)
		json.Unmarshal(b, &cfg)
		return hasInbound(cfg)
	}
	if !inbound(n0) {
		t.Fatal("vps1 has no VPN inbound")
	}
	// vps3 comes back, still with its own live record: a neighbour tells
	// it it was removed; it stops serving and exchanging.
	if rec, _ := n2.a.Replica().Get(model.KindNode, n2.id); rec.Deleted {
		t.Fatal("vps3 knew of its removal while down")
	}
	c.net.link(n2.id, n0.id, true)
	c.net.link(n2.id, n1.id, true)
	c.start(n2)
	waitFor(t, 5*time.Second, "vps3 learns of its removal", func() bool {
		rec, _ := n2.a.Replica().Get(model.KindNode, n2.id)
		return rec.Deleted
	})
	waitFor(t, 5*time.Second, "vps3 stops serving", func() bool {
		return !n2.xr.hasUser("d-1") && len(n2.a.PeerStatus()) == 0 && !inbound(n2)
	})
	// It learned nothing made after its removal: a new client reaches
	// vps1 and vps2, never vps3.
	newer := c.sign(model.KindClient, "c-9", model.Client{Name: "zed", Status: model.ClientActive}, false)
	c.deliver(n0, newer)
	waitFor(t, 5*time.Second, "vps2 gets the new record", func() bool { return has(n1, newer) })
	never(t, 500*time.Millisecond, "vps3 got a record made after its removal", func() bool { return has(n2, newer) })

	// vps2 is removed as compromised, with a new node-to-node credential;
	// vps1 drops what vps2 signed.
	n1.xr.traffic("d-1", 0, 1_000_000)
	k1 := state.UsageKey{Node: n1.id, Device: "d-1", Period: period}
	waitFor(t, 5*time.Second, "vps1 holds vps2's counter", func() bool { return n0.a.Usage().Snapshot()[k1].Down == 1_000_000 })
	peering := c.sign(model.KindPeering, c.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false)
	c.deliver(n0, c.removeRecord(n1, "vps2", true), peering)
	if n0.a.Usage().HasNode(n1.id) {
		t.Fatal("counters of the compromised node kept")
	}
	if _, ok := n0.a.Reports().Get(n1.id); ok {
		t.Fatal("report of the compromised node kept")
	}
	if n0.a.Usage().Total("d-1", period).Down != 4_000_000 {
		t.Fatalf("total after the compromised removal: %+v", n0.a.Usage().Total("d-1", period))
	}
	waitFor(t, 5*time.Second, "vps1's xray loads the new peer credential", func() bool {
		n0.xr.mu.Lock()
		defer n0.xr.mu.Unlock()
		return n0.xr.users[model.PeerUserID] == mustPeering(t, peering)
	})
	// vps2 still calls: refused (no key for it now), never dismissed.
	if _, err := n1.a.PeerRound(t.Context(), n0.id); err == nil {
		t.Fatal("a compromised node's round accepted")
	} else if pe, ok := err.(*peerapi.Error); !ok || pe.Code != peerapi.CodeUnauthorized {
		t.Fatalf("compromised node's round: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if n0.a.Usage().HasNode(n1.id) {
		t.Fatal("counters of the compromised node came back")
	}
}

func mustPeering(t *testing.T, rec state.Record) string {
	t.Helper()
	var p model.Peering
	if err := json.Unmarshal(rec.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p.VLESSUUID
}

func hasObsID(a *Agent, id string) bool {
	for _, x := range a.obsDigest() {
		if x == id {
			return true
		}
	}
	return false
}

// hasInbound: the xray config has the VPN inbound.
func hasInbound(cfg map[string]any) bool {
	ins, _ := cfg["inbounds"].([]any)
	for _, in := range ins {
		if m, ok := in.(map[string]any); ok && m["protocol"] == "vless" {
			return true
		}
	}
	return false
}
