package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"
)

func reportKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signedReport(priv ed25519.PrivateKey, seq int64, payload string) NodeReport {
	r := NodeReport{NodeID: string(KeyIDOf(priv.Public().(ed25519.PublicKey))), Seq: seq, Payload: []byte(payload)}
	r.Sign(priv)
	return r
}

// A report verifies only with its node's key and unchanged.
func TestReportSignature(t *testing.T) {
	pub, priv := reportKey(t)
	otherPub, otherPriv := reportKey(t)
	r := signedReport(priv, 1000, `{"usage":[{"device":"d-1","period":"2026-12","up":1,"down":2}]}`)
	if err := CheckReport(r, pub); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*NodeReport){
		"payload": func(x *NodeReport) {
			x.Payload = []byte(`{"usage":[{"device":"d-1","period":"2026-12","up":1,"down":3}]}`)
		},
		"seq":       func(x *NodeReport) { x.Seq++ },
		"node":      func(x *NodeReport) { x.NodeID = string(KeyIDOf(otherPub)) },
		"signature": func(x *NodeReport) { x.Sig = append([]byte{}, x.Sig...); x.Sig[0] ^= 1 },
	}
	for name, mod := range cases {
		x := r
		mod(&x)
		if err := CheckReport(x, pub); err == nil {
			t.Errorf("%s changed: accepted", name)
		}
	}
	// Another node's key, even when the report names that node.
	if err := CheckReport(r, otherPub); !errors.Is(err, ErrReportSignature) {
		t.Errorf("other key: %v", err)
	}
	forged := NodeReport{NodeID: r.NodeID, Seq: 2000, Payload: r.Payload}
	forged.Sign(otherPriv)
	if err := CheckReport(forged, pub); !errors.Is(err, ErrReportSignature) {
		t.Errorf("report about a node signed by another: %v", err)
	}
	for name, x := range map[string]NodeReport{
		"seq 0":        signedReport(priv, 0, `{}`),
		"too large":    signedReport(priv, 1, `{"x":"`+strings.Repeat("a", MaxReportPayload)+`"}`),
		"bad node id":  {NodeID: "nope", Seq: 1, Payload: []byte(`{}`), Sig: make([]byte, 64)},
		"bad payload":  signedReport(priv, 1, `[`),
		"bad period":   signedReport(priv, 1, `{"usage":[{"device":"d-1","period":"2026-13","up":1}]}`),
		"bad device":   signedReport(priv, 1, `{"usage":[{"device":"d 1","period":"2026-12","up":1}]}`),
		"short sig":    {NodeID: r.NodeID, Seq: 1, Payload: []byte(`{}`), Sig: []byte{1}},
		"many entries": signedReport(priv, 1, manyEntries(MaxReportEntries+1)),
	} {
		if err := CheckReport(x, pub); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckReport(signedReport(priv, 1, manyEntries(MaxReportEntries)), pub); err != nil {
		t.Errorf("entries at the limit: %v", err)
	}
}

func manyEntries(n int) string {
	var u []ReportUsage
	for i := range n {
		u = append(u, ReportUsage{Device: fmt.Sprintf("d-%d", i), Period: "2026-12", Up: 1})
	}
	b, _ := json.Marshal(map[string]any{"usage": u})
	return string(b)
}

// The counters of a report belong to its author, whatever else the
// payload says; unknown fields are ignored.
func TestReportCountersAreTheAuthors(t *testing.T) {
	_, priv := reportKey(t)
	other := strings.Repeat("ab", 8)
	r := signedReport(priv, 1, `{"time":"2026-12-16T10:00:00Z","health":{"cpu_percent":5},"future":1,
		"usage":[{"node":"`+other+`","device":"d-1","period":"2026-12","up":5,"down":7},
		         {"device":"d-1","period":"2026-11","up":1,"down":1}]}`)
	got, err := ReportCounters(r)
	if err != nil {
		t.Fatal(err)
	}
	want := map[UsageKey]Usage{
		{Node: r.NodeID, Device: "d-1", Period: "2026-12"}: {Up: 5, Down: 7},
		{Node: r.NodeID, Device: "d-1", Period: "2026-11"}: {Up: 1, Down: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("counters: %v", got)
	}
}

// The set keeps the latest report of each node; equal seqs resolve the
// same way everywhere.
func TestReportSet(t *testing.T) {
	_, a := reportKey(t)
	_, b := reportKey(t)
	s := NewReportSet()
	r1, r2 := signedReport(a, 10, `{}`), signedReport(a, 20, `{}`)
	if !s.Put(r2) || s.Put(r1) {
		t.Fatal("older report replaced a newer one")
	}
	if got, _ := s.Get(r1.NodeID); got.Seq != 20 {
		t.Fatalf("held %d", got.Seq)
	}
	x, y := signedReport(a, 30, `{"a":1}`), signedReport(a, 30, `{"a":2}`)
	s1, s2 := NewReportSet(), NewReportSet()
	s1.Put(x)
	s1.Put(y)
	s2.Put(y)
	s2.Put(x)
	g1, _ := s1.Get(x.NodeID)
	g2, _ := s2.Get(x.NodeID)
	if string(g1.Sig) != string(g2.Sig) {
		t.Fatal("equal seqs resolved differently by order")
	}
	rb := signedReport(b, 5, `{}`)
	s.Put(rb)
	d := s.Digest(nil)
	if len(d) != 2 || d[r1.NodeID] != 20 || d[rb.NodeID] != 5 {
		t.Fatalf("digest %v", d)
	}
	if m := s.Missing(ReportDigest{r1.NodeID: 20}, nil); len(m) != 1 || m[0].NodeID != rb.NodeID {
		t.Fatalf("missing %v", m)
	}
	if m := s.Missing(ReportDigest{r1.NodeID: 19, rb.NodeID: 6}, nil); len(m) != 1 || m[0].Seq != 20 {
		t.Fatalf("missing %v", m)
	}
	keepA := func(id string) bool { return id == r1.NodeID }
	if m := s.Missing(nil, keepA); len(m) != 1 || m[0].NodeID != r1.NodeID {
		t.Fatalf("missing with filter %v", m)
	}
	if d := s.Digest(keepA); len(d) != 1 {
		t.Fatalf("digest with filter %v", d)
	}
	if all := s.All(); len(all) != 2 || all[0].NodeID > all[1].NodeID {
		t.Fatalf("all %v", all)
	}
}

// reportNode is a node of the property test: its key, its own counters
// and what it holds of the others', accepting reports as the agent does.
type reportNode struct {
	id    string
	priv  ed25519.PrivateKey
	seq   int64
	own   map[string]uint64 // device -> bytes, this node's counters
	set   *ReportSet
	usage *UsageSet
}

func (n *reportNode) report() NodeReport {
	n.seq++
	var u []ReportUsage
	for d, v := range n.own {
		u = append(u, ReportUsage{Device: d, Period: "2026-12", Up: v, Down: v})
	}
	b, _ := json.Marshal(map[string]any{"usage": u})
	r := NodeReport{NodeID: n.id, Seq: n.seq, Payload: b}
	r.Sign(n.priv)
	n.set.Put(r)
	return r
}

// accept is AcceptReports of the agent: unknown node ignored, older
// ignored, bad rejected, own counters never taken.
func (n *reportNode) accept(keys map[string]ed25519.PublicKey, reps []NodeReport) {
	for _, r := range reps {
		key := keys[r.NodeID]
		if key == nil || !n.set.Newer(r) || CheckReport(r, key) != nil {
			continue
		}
		n.set.Put(r)
		if r.NodeID == n.id {
			n.seq = max(n.seq, r.Seq)
			continue
		}
		c, _ := ReportCounters(r)
		for k, u := range c {
			n.usage.Merge(k, u)
		}
	}
}

// TestPropertyReportExchange: nodes count traffic and make reports, run
// rounds (sync with report digests, push) over links that break, losing
// answers, while a compromised node sends reports about others signed with
// its own key. Once the links are up and
// the rounds settle, every node holds the same latest report of every
// node, every node's copy of node X's counters is what X last reported
// (merged by maximum), nobody's own counters came from a report, and the
// forger's reports about others never landed.
func TestPropertyReportExchange(t *testing.T) {
	seed := *propSeed
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("seed %d (rerun with -prop.seed=%d)", seed, seed)
	for run := range *propRuns {
		rng := mrand.New(mrand.NewPCG(seed, uint64(run)+2<<32))
		nodes := make([]*reportNode, 2+rng.IntN(4))
		keys := map[string]ed25519.PublicKey{}
		for i := range nodes {
			pub, priv := reportKey(t)
			nodes[i] = &reportNode{id: string(KeyIDOf(pub)), priv: priv, own: map[string]uint64{},
				set: NewReportSet(), usage: NewUsageSet()}
			keys[nodes[i].id] = pub
		}
		forger := nodes[0]
		fail := func(format string, a ...any) {
			t.Helper()
			t.Fatalf("run %d (seed %d, %d nodes): %s", run, seed, len(nodes), fmt.Sprintf(format, a...))
		}
		round := func(a, b *reportNode, lossy bool) {
			b.report() // the callee refreshes its report when answering
			resp, digest := b.set.Missing(a.set.Digest(nil), nil), b.set.Digest(nil)
			if lossy && rng.IntN(8) == 0 {
				return
			}
			a.accept(keys, resp)
			push := a.set.Missing(digest, nil)
			if lossy && rng.IntN(8) == 0 {
				return
			}
			b.accept(keys, push)
		}
		up := map[[2]int]bool{}
		for range *propSteps {
			for _, n := range nodes {
				if rng.IntN(2) == 0 {
					n.own[fmt.Sprintf("d-%d", rng.IntN(4))] += uint64(rng.IntN(1000))
				}
			}
			if rng.IntN(3) == 0 {
				// The forger signs a report about another node with its
				// own key and hands it to someone.
				victim := nodes[1+rng.IntN(len(nodes)-1)]
				f := NodeReport{NodeID: victim.id, Seq: victim.seq + 1000, Payload: []byte(`{"usage":[{"device":"d-0","period":"2026-12","up":999999999}]}`)}
				f.Sign(forger.priv)
				pick(rng, nodes).accept(keys, []NodeReport{f})
			}
			if rng.IntN(2) == 0 {
				i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if i != j {
					up[[2]int{i, j}] = !up[[2]int{i, j}]
				}
			}
			for range rng.IntN(len(nodes) * len(nodes)) {
				i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if i != j && up[[2]int{i, j}] {
					nodes[i].report()
					round(nodes[i], nodes[j], true)
				}
			}
		}
		// The links heal; rounds without new reports settle.
		for range 3 {
			for i, a := range nodes {
				for j, b := range nodes {
					if i != j {
						resp, digest := b.set.Missing(a.set.Digest(nil), nil), b.set.Digest(nil)
						a.accept(keys, resp)
						b.accept(keys, a.set.Missing(digest, nil))
					}
				}
			}
		}
		want := nodes[0].set.All()
		for i, n := range nodes {
			if got := n.set.All(); !reflect.DeepEqual(got, want) {
				fail("node %d holds other reports than node 0", i)
			}
		}
		for _, x := range nodes {
			latest, ok := nodes[0].set.Get(x.id)
			if !ok {
				continue // never reported to anyone
			}
			c, _ := ReportCounters(latest)
			for i, n := range nodes {
				snap := n.usage.Snapshot()
				for k, u := range snap {
					if k.Node == n.id {
						fail("node %d holds counters of its own from a report: %v", i, k)
					}
					if k.Node == x.id && n.id != x.id && c[k] != u {
						fail("node %d: %v = %v, %s last reported %v", i, k, u, x.id, c[k])
					}
					if u.Up >= 999999999 {
						fail("node %d took a forged counter %v", i, k)
					}
				}
				for k, u := range c {
					if n.id != x.id && snap[k] != u {
						fail("node %d lacks %v of %s", i, k, x.id)
					}
				}
			}
		}
	}
}

// TestPropertyReportExchangeRemoval extends the report exchange with
// removal (docs/M3.md, 7.3): one node is removed with its key in the
// tombstone and, in half of the runs, the forger is removed as
// compromised. The tombstones reach some nodes at once and spread with the
// rounds (and from the admin at the end); a removed node keeps reporting
// until it learns of its removal, a node that knows of a removal stops
// calling the removed node, a node that learns of a compromised node drops
// its report and counters and takes none again. After quiet the nodes
// still in the cluster hold the same reports, the removed node's latest
// report and counters are everywhere (its traffic still counts), and
// nothing of the compromised node is left anywhere.
func TestPropertyReportExchangeRemoval(t *testing.T) {
	seed := *propSeed
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("seed %d (rerun with -prop.seed=%d)", seed, seed)
	const removed, compromised = "removed", "compromised"
	for run := range *propRuns {
		rng := mrand.New(mrand.NewPCG(seed, uint64(run)+7<<32))
		nodes := make([]*reportNode, 3+rng.IntN(3))
		keys := map[string]ed25519.PublicKey{}
		for i := range nodes {
			pub, priv := reportKey(t)
			nodes[i] = &reportNode{id: string(KeyIDOf(pub)), priv: priv, own: map[string]uint64{},
				set: NewReportSet(), usage: NewUsageSet()}
			keys[nodes[i].id] = pub
		}
		forger, gone := nodes[0], nodes[1]
		evil := rng.IntN(2) == 0
		fail := func(format string, a ...any) {
			t.Helper()
			t.Fatalf("run %d (seed %d, %d nodes, compromised %v): %s", run, seed, len(nodes), evil, fmt.Sprintf(format, a...))
		}
		// knows[i][x]: what node i knows of node x's removal.
		knows := make([]map[string]string, len(nodes))
		for i := range knows {
			knows[i] = map[string]string{}
		}
		keyAt := func(i int) map[string]ed25519.PublicKey {
			out := map[string]ed25519.PublicKey{}
			for id, k := range keys {
				if knows[i][id] != compromised {
					out[id] = k
				}
			}
			return out
		}
		keep := func(i int) func(string) bool {
			return func(node string) bool { return knows[i][node] != compromised }
		}
		learn := func(i int, x, what string) {
			if knows[i][x] == compromised || knows[i][x] == what {
				return
			}
			knows[i][x] = what
			if what == compromised && nodes[i].id != x {
				nodes[i].set.Delete(x)
				nodes[i].usage.DropNode(x)
			}
		}
		// spread: a round carries the tombstones each side holds.
		spread := func(i, j int) {
			for x, w := range knows[j] {
				learn(i, x, w)
			}
			for x, w := range knows[i] {
				learn(j, x, w)
			}
		}
		out := func(i int) bool { // a node that knows it was removed
			return knows[i][nodes[i].id] != ""
		}
		round := func(i, j int, lossy bool) {
			a, b := nodes[i], nodes[j]
			if !out(j) {
				b.report()
			}
			resp, digest := b.set.Missing(a.set.Digest(keep(i)), keep(j)), b.set.Digest(keep(j))
			if lossy && rng.IntN(8) == 0 {
				return
			}
			for x, w := range knows[j] { // records first
				learn(i, x, w)
			}
			a.accept(keyAt(i), resp)
			push := a.set.Missing(digest, keep(i))
			if lossy && rng.IntN(8) == 0 {
				return
			}
			for x, w := range knows[i] {
				learn(j, x, w)
			}
			b.accept(keyAt(j), push)
		}
		remove := func(x *reportNode, what string) {
			for i := range nodes {
				if rng.IntN(2) == 0 {
					learn(i, x.id, what)
				}
			}
		}
		removeAt, compAt := rng.IntN(*propSteps), rng.IntN(*propSteps)
		up := map[[2]int]bool{}
		for step := range *propSteps {
			if step == removeAt {
				remove(gone, removed)
			}
			if evil && step == compAt {
				remove(forger, compromised)
			}
			for i, n := range nodes {
				if !out(i) && rng.IntN(2) == 0 {
					n.own[fmt.Sprintf("d-%d", rng.IntN(4))] += uint64(rng.IntN(1000))
				}
			}
			if rng.IntN(3) == 0 {
				victim := nodes[1+rng.IntN(len(nodes)-1)]
				f := NodeReport{NodeID: victim.id, Seq: victim.seq + 1000, Payload: []byte(`{"usage":[{"device":"d-0","period":"2026-12","up":999999999}]}`)}
				f.Sign(forger.priv)
				k := rng.IntN(len(nodes))
				nodes[k].accept(keyAt(k), []NodeReport{f})
			}
			if rng.IntN(2) == 0 {
				i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if i != j {
					up[[2]int{i, j}] = !up[[2]int{i, j}]
				}
			}
			for range rng.IntN(len(nodes) * len(nodes)) {
				i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if i == j || !up[[2]int{i, j}] || out(i) || knows[i][nodes[j].id] != "" {
					continue
				}
				nodes[i].report()
				round(i, j, true)
			}
		}
		// Quiet: the admin delivers every tombstone to every node; the
		// nodes still in the cluster run rounds until nothing moves.
		for i := range nodes {
			learn(i, gone.id, removed)
			if evil {
				learn(i, forger.id, compromised)
			}
		}
		var live []int
		for i := range nodes {
			if !out(i) {
				live = append(live, i)
			}
		}
		for range 3 {
			for _, i := range live {
				for _, j := range live {
					if i != j {
						resp, digest := nodes[j].set.Missing(nodes[i].set.Digest(keep(i)), keep(j)), nodes[j].set.Digest(keep(j))
						nodes[i].accept(keyAt(i), resp)
						nodes[j].accept(keyAt(j), nodes[i].set.Missing(digest, keep(i)))
						spread(i, j)
					}
				}
			}
		}
		ref := nodes[live[0]]
		want := ref.set.All()
		for _, i := range live {
			if got := nodes[i].set.All(); !reflect.DeepEqual(got, want) {
				fail("node %d holds other reports than node %d", i, live[0])
			}
		}
		for _, i := range live {
			n := nodes[i]
			if evil {
				if _, ok := n.set.Get(forger.id); ok || n.usage.HasNode(forger.id) {
					fail("node %d still holds data of the compromised node", i)
				}
			}
			latest, ok := n.set.Get(gone.id)
			if !ok {
				continue // it never reported to anyone still here
			}
			c, _ := ReportCounters(latest)
			snap := n.usage.Snapshot()
			for k, u := range c {
				if snap[k] != u {
					fail("node %d: %v of the removed node = %v, it last reported %v", i, k, snap[k], u)
				}
			}
			for k := range snap {
				if k.Node == n.id {
					fail("node %d holds counters of its own from a report", i)
				}
			}
		}
	}
}
