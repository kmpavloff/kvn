package state

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// peerRound is one node-to-node round (docs/M3.md, 3.3) as the agent runs
// it: the caller sends its digest, applies what the callee returns, then
// pushes what the callee's digest (taken at sync time) lacks. Either answer
// may be lost on the way.
func peerRound(rng *rand.Rand, caller, callee *Replica) {
	missing, digest := callee.Missing(caller.Digest()), callee.Digest()
	if rng.IntN(8) == 0 {
		return // the sync answer is lost
	}
	caller.ApplyAll(missing)
	push := caller.Missing(digest)
	if rng.IntN(8) == 0 {
		return // the push is lost
	}
	callee.ApplyAll(push)
}

// adminSync is the admin's sync with one node (cluster.sync): pull, push.
func adminSync(m, x *Replica) {
	m.ApplyAll(x.Missing(m.Digest()))
	x.ApplyAll(m.Missing(x.Digest()))
}

// settleRounds runs rounds over every link (all up, nothing lost) until
// no replica changes in a full pass.
func settleRounds(nodes []*Replica) error {
	for range 40 {
		changed := false
		for i, a := range nodes {
			for j, b := range nodes {
				if i == j {
					continue
				}
				missing, digest := b.Missing(a.Digest()), b.Digest()
				n1, _ := a.ApplyAll(missing)
				n2, _ := b.ApplyAll(a.Missing(digest))
				changed = changed || n1+n2 > 0
			}
		}
		if !changed {
			return nil
		}
	}
	return fmt.Errorf("rounds do not settle")
}

// TestPropertyNodeExchange: records are delivered by the admin to whichever
// nodes it reaches at the moment (none, some, all), attackers send their
// forgeries to random nodes, the admin sometimes syncs with one node, and
// nodes run rounds with each other over links that break and heal, losing
// answers now and then. At every point each node holds only what the trust
// rules allow; once the links are up, the rounds settle with every node
// holding the same records without the admin, and after the admin syncs
// with any one node, the admin's records.
func TestPropertyNodeExchange(t *testing.T) {
	seed := *propSeed
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("seed %d (rerun with -prop.seed=%d)", seed, seed)
	for run := range *propRuns {
		rng := rand.New(rand.NewPCG(seed, uint64(run)+1<<32))
		h := newHistory(t, rng)
		nodes := make([]*Replica, 2+rng.IntN(4))
		for i := range nodes {
			nodes[i] = NewReplica(h.rootPub)
		}
		up := map[[2]int]bool{}
		flip := func() {
			i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
			if i != j {
				v := !up[[2]int{i, j}]
				up[[2]int{i, j}], up[[2]int{j, i}] = v, v
			}
		}
		for range len(nodes) * 2 {
			flip()
		}
		fail := func(format string, a ...any) {
			t.Helper()
			t.Fatalf("run %d (seed %d, %d nodes): %s\nhistory:\n  %s", run, seed, len(nodes), fmt.Sprintf(format, a...), strings.Join(h.log, "\n  "))
		}
		trust := func(what string) {
			t.Helper()
			for i, x := range nodes {
				if msg := h.checkTrust(x); msg != "" {
					fail("%s: node %d: %s", what, i, msg)
				}
			}
		}
		// While records are still under way a node may lack a revocation
		// (so hold the revoked key's records), but never holds anything
		// signed by a key the root never granted.
		partialTrust := func(what string) {
			t.Helper()
			granted, _ := h.truth()
			for i, x := range nodes {
				for _, rec := range x.Records() {
					if rec.Kind == KindAdmin && rec.Author != h.rootID() || rec.Author != h.rootID() && !granted[rec.Author] {
						fail("%s: node %d holds %s/%s by %s", what, i, rec.Kind, rec.ID, rec.Author)
					}
				}
			}
		}
		delivered := 0
		for step := range *propSteps {
			h.step()
			fresh := h.all[delivered:]
			delivered = len(h.all)
			for _, x := range nodes {
				if rng.IntN(2) == 0 {
					applyRandomly(rng, x, fresh)
				}
			}
			if rng.IntN(4) == 0 {
				adminSync(h.m, pick(rng, nodes))
			}
			for range rng.IntN(2 * len(nodes) * len(nodes)) {
				i, j := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if i != j && up[[2]int{i, j}] {
					peerRound(rng, nodes[i], nodes[j])
				}
			}
			if rng.IntN(2) == 0 {
				flip()
			}
			partialTrust(fmt.Sprintf("step %d", step))
		}
		if msg := h.checkTrust(h.m); msg != "" {
			fail("master: %s", msg)
		}
		// The links heal: the nodes agree among themselves.
		if err := settleRounds(nodes); err != nil {
			fail("%v", err)
		}
		// (A revocation that reached no node yet is not in effect.)
		partialTrust("settled")
		for i := 1; i < len(nodes); i++ {
			if d := diffState(nodes[0], nodes[i]); d != "" {
				fail("node %d vs node 0 after the rounds: %s", i, d)
			}
		}
		// The admin syncs with one node (any, as each command does with
		// those it reaches), then rounds: the admin's state everywhere.
		// One sync may not do: a revocation the admin pushes drops a
		// revoked key's forged newer version, and the honest older one
		// comes back with the next sync.
		for k := 0; ; k++ {
			adminSync(h.m, pick(rng, nodes))
			if err := settleRounds(nodes); err != nil {
				fail("%v", err)
			}
			if diffState(h.m, nodes[0]) == "" {
				break
			}
			if k == 10 {
				fail("node 0 vs master after %d admin syncs: %s", k+1, diffState(h.m, nodes[0]))
			}
		}
		trust("after the admin sync")
		for i, x := range nodes {
			if d := diffState(h.m, x); d != "" {
				fail("node %d vs master: %s", i, d)
			}
		}
	}
}
