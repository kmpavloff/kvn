package state

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
)

type obsNode struct {
	id   string
	priv ed25519.PrivateKey
}

func newObsNode() obsNode {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return obsNode{id: string(KeyIDOf(priv.Public().(ed25519.PublicKey))), priv: priv}
}

func (n obsNode) obs(device string, key ed25519.PublicKey, inv InviteRef, at int64) EnrollObs {
	o := EnrollObs{NodeID: n.id, DeviceID: device, DeviceKey: key, TokenHash: inv.TokenHash,
		InviteExpires: inv.Expires, EnrolledAt: at}
	o.Sign(n.priv)
	return o
}

func devKey(i int) ed25519.PublicKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("device key %d", i)))
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

func invite(i int, expires int64) InviteRef {
	h := sha256.Sum256([]byte(fmt.Sprintf("token %d", i)))
	return InviteRef{TokenHash: h[:], Expires: expires}
}

func TestEnrollObsSignature(t *testing.T) {
	n, other := newObsNode(), newObsNode()
	o := n.obs("d-1", devKey(1), invite(1, 1000), 500)
	pub := n.priv.Public().(ed25519.PublicKey)
	if err := CheckEnrollObs(o, pub); err != nil {
		t.Fatal(err)
	}
	if err := CheckEnrollObs(o, other.priv.Public().(ed25519.PublicKey)); err != ErrEnrollObsSignature {
		t.Fatalf("other node's key: %v", err)
	}
	id := o.ID()
	for name, mod := range map[string]func(*EnrollObs){
		"device":     func(x *EnrollObs) { x.DeviceID = "d-2" },
		"key":        func(x *EnrollObs) { x.DeviceKey = devKey(2) },
		"token":      func(x *EnrollObs) { x.TokenHash = invite(2, 0).TokenHash },
		"expires":    func(x *EnrollObs) { x.InviteExpires++ },
		"enrolledAt": func(x *EnrollObs) { x.EnrolledAt-- },
		"node":       func(x *EnrollObs) { x.NodeID = other.id },
	} {
		x := o
		x.DeviceKey, x.TokenHash = slices.Clone(o.DeviceKey), slices.Clone(o.TokenHash)
		mod(&x)
		if x.ID() == id {
			t.Errorf("%s: same ID", name)
		}
		if CheckEnrollObs(x, pub) == nil {
			t.Errorf("%s: still verifies", name)
		}
	}
	// The ID does not cover the signature.
	x := o
	x.Sig = make([]byte, 64)
	if x.ID() != id {
		t.Fatal("ID depends on the signature")
	}
	for name, mod := range map[string]func(*EnrollObs){
		"no sig":     func(x *EnrollObs) { x.Sig = nil },
		"short key":  func(x *EnrollObs) { x.DeviceKey = x.DeviceKey[:31] },
		"bad device": func(x *EnrollObs) { x.DeviceID = "d 1" },
		"zero time":  func(x *EnrollObs) { x.EnrolledAt = 0 },
		"bad node":   func(x *EnrollObs) { x.NodeID = "nope" },
	} {
		x := o
		mod(&x)
		if err := CheckEnrollObs(x, pub); err != ErrEnrollObsMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func ids(obs []EnrollObs) string {
	var s []string
	for _, o := range obs {
		s = append(s, o.ID()[:8])
	}
	return strings.Join(s, ",")
}

// The computed enrollment: earliest of the current invite in force; other
// keys of it compete and lose (conflict); keys of older invites are
// superseded; duplicates of one key count as one; a revoked device keeps
// its observations; the bounds.
func TestComputeEnrollment(t *testing.T) {
	a, b := newObsNode(), newObsNode()
	inv1, inv2 := invite(1, 1000), invite(2, 2000)
	k1, k2, k3 := devKey(1), devKey(2), devKey(3)
	cases := []struct {
		name     string
		obs      []EnrollObs
		current  *InviteRef
		inForce  ed25519.PublicKey
		super    []ed25519.PublicKey
		conflict bool
	}{
		{"one", []EnrollObs{a.obs("d", k1, inv1, 10)}, &inv1, k1, nil, false},
		{"not enrolled yet", nil, &inv1, nil, nil, false},
		// Two apps took the link on two nodes before they heard of each
		// other: the earlier wins, whichever node saw it.
		{"race", []EnrollObs{b.obs("d", k2, inv1, 11), a.obs("d", k1, inv1, 10)}, &inv1, k1, []ed25519.PublicKey{k2}, true},
		// Equal times: the node ID decides, then the key.
		{"race, same time", []EnrollObs{a.obs("d", k2, inv1, 10), b.obs("d", k1, inv1, 10)}, &inv1,
			map[bool]ed25519.PublicKey{true: k2, false: k1}[a.id < b.id],
			[]ed25519.PublicKey{map[bool]ed25519.PublicKey{true: k1, false: k2}[a.id < b.id]}, true},
		// The same app on two nodes (lost answer): one enrollment.
		{"duplicate", []EnrollObs{b.obs("d", k1, inv1, 12), a.obs("d", k1, inv1, 10)}, &inv1, k1, nil, false},
		// Reset: the old installation is superseded until and after the
		// new one enrolls.
		{"reset, not re-enrolled", []EnrollObs{a.obs("d", k1, inv1, 10)}, &inv2, nil, []ed25519.PublicKey{k1}, false},
		{"reset, re-enrolled", []EnrollObs{a.obs("d", k1, inv1, 10), b.obs("d", k2, inv2, 50)}, &inv2, k2, []ed25519.PublicKey{k1}, false},
		// Clock skew: an observation of the new invite earlier than one of
		// the old changes nothing: the invite decides first.
		{"reset, skewed", []EnrollObs{a.obs("d", k1, inv1, 100), b.obs("d", k2, inv2, 5)}, &inv2, k2, []ed25519.PublicKey{k1}, false},
		// The same installation enrolled again after a reset: in force, not
		// superseded.
		{"reset to the same app", []EnrollObs{a.obs("d", k1, inv1, 10), a.obs("d", k1, inv2, 20)}, &inv2, k1, nil, false},
		// Revoked: no current invite; the latest invite's enrollment stands
		// for the device (its app hears "revoked"), the others superseded.
		{"revoked", []EnrollObs{a.obs("d", k1, inv1, 10), b.obs("d", k2, inv2, 50), a.obs("d", k3, inv2, 60)}, nil, k2,
			[]ed25519.PublicKey{k3, k1}, false},
	}
	for _, tc := range cases {
		ret := RetainEnrollments(tc.obs, tc.current)
		st := ComputeEnrollment(ret, tc.current)
		var got ed25519.PublicKey
		if st.InForce != nil {
			got = st.InForce.DeviceKey
		}
		if !bytes.Equal(got, tc.inForce) {
			t.Errorf("%s: in force %x, want %x", tc.name, got, tc.inForce)
		}
		if len(st.Superseded) != len(tc.super) {
			t.Errorf("%s: superseded %d, want %d", tc.name, len(st.Superseded), len(tc.super))
		} else {
			for i := range tc.super {
				if !bytes.Equal(st.Superseded[i], tc.super[i]) {
					t.Errorf("%s: superseded[%d] differs", tc.name, i)
				}
			}
		}
		if st.Conflict != tc.conflict {
			t.Errorf("%s: conflict %v", tc.name, st.Conflict)
		}
	}
}

func TestRetainBounds(t *testing.T) {
	n := newObsNode()
	cur := invite(0, 10)
	var obs []EnrollObs
	// Ten invites (the current one with the earliest expiry), ten keys each.
	for i := range 10 {
		inv := invite(i, int64(10+i*10))
		if i == 0 {
			inv = cur
		}
		for k := range 10 {
			obs = append(obs, n.obs("d", devKey(100*i+k), inv, int64(1000-k)))
		}
	}
	ret := RetainEnrollments(obs, &cur)
	if len(ret) != (EnrollInvitesPerDevice+1)*EnrollKeysPerInvite {
		t.Fatalf("retained %d", len(ret))
	}
	perInvite := map[int64][]int64{}
	for _, o := range ret {
		perInvite[o.InviteExpires] = append(perInvite[o.InviteExpires], o.EnrolledAt)
	}
	// The current invite and the four with the latest expiry; per invite
	// the four earliest keys.
	for _, exp := range []int64{10, 100, 90, 80, 70} {
		if !slices.Equal(perInvite[exp], []int64{991, 992, 993, 994}) {
			t.Fatalf("invite expiring %d: %v", exp, perInvite[exp])
		}
	}
	st := ComputeEnrollment(ret, &cur)
	if st.InForce == nil || st.InForce.EnrolledAt != 991 || !st.Conflict {
		t.Fatalf("state: %+v", st)
	}
	// Later observations cannot push the enrollment in force out (a flood
	// of later ones is dropped); an earlier one can (a backdated
	// observation, docs/M3.md 8).
	flood := append([]EnrollObs{}, ret...)
	for k := range 50 {
		flood = append(flood, n.obs("d", devKey(5000+k), cur, int64(2000+k)))
	}
	if got := RetainEnrollments(flood, &cur); ids(got) != ids(ret) {
		t.Fatal("later observations changed the retained set")
	}
}

// For a fixed current invite, Retain(A ∪ B) = Retain(Retain(A) ∪ B).
func TestRetainClosure(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	nodes := []obsNode{newObsNode(), newObsNode(), newObsNode()}
	for iter := range 300 {
		var all []EnrollObs
		for range rng.IntN(40) {
			n := nodes[rng.IntN(len(nodes))]
			inv := invite(rng.IntN(7), int64(rng.IntN(5)))
			all = append(all, n.obs("d", devKey(rng.IntN(8)), inv, int64(1+rng.IntN(20))))
		}
		var cur *InviteRef
		if rng.IntN(4) > 0 {
			c := invite(rng.IntN(7), int64(rng.IntN(5)))
			cur = &c
		}
		cut := rng.IntN(len(all) + 1)
		a, b := all[:cut], all[cut:]
		want := RetainEnrollments(slices.Clone(all), cur)
		got := RetainEnrollments(append(RetainEnrollments(slices.Clone(a), cur), b...), cur)
		if ids(got) != ids(want) {
			t.Fatalf("iteration %d: Retain(A∪B)=%s, Retain(Retain(A)∪B)=%s", iter, ids(want), ids(got))
		}
		// Idempotent and independent of order and duplicates.
		shuffled := append(slices.Clone(all), all...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if ids(RetainEnrollments(shuffled, cur)) != ids(want) || ids(RetainEnrollments(slices.Clone(want), cur)) != ids(want) {
			t.Fatalf("iteration %d: order or duplicates matter", iter)
		}
	}
}

// simNode holds a node's view in the exchange simulation: its retained
// observations per device and its copy of each device's current invite.
type simNode struct {
	obs map[string][]EnrollObs
	cur map[string]*InviteRef
}

func (n *simNode) offer(obs []EnrollObs) (kept int) {
	byDev := map[string][]EnrollObs{}
	for _, o := range obs {
		byDev[o.DeviceID] = append(byDev[o.DeviceID], o)
	}
	for dev, cand := range byDev {
		held := map[string]bool{}
		for _, o := range n.obs[dev] {
			held[o.ID()] = true
		}
		next := RetainEnrollments(append(slices.Clone(n.obs[dev]), cand...), n.cur[dev])
		for _, o := range next {
			if !held[o.ID()] {
				kept++
			}
		}
		n.obs[dev] = next
	}
	return kept
}

func (n *simNode) setCurrent(dev string, inv *InviteRef) {
	n.cur[dev] = inv
	n.obs[dev] = RetainEnrollments(n.obs[dev], inv)
}

func (n *simNode) digest() map[string]bool {
	d := map[string]bool{}
	for _, list := range n.obs {
		for _, o := range list {
			d[o.ID()] = true
		}
	}
	return d
}

func (n *simNode) missing(d map[string]bool) []EnrollObs {
	var out []EnrollObs
	for _, list := range n.obs {
		for _, o := range list {
			if !d[o.ID()] {
				out = append(out, o)
			}
		}
	}
	return out
}

// round: caller sends its digest, takes the callee's missing ones, pushes
// what the callee lacks (as the agent's PeerRound). Answers may be lost.
func simRound(rng *mrand.Rand, caller, callee *simNode, lossy bool) int {
	missing, digest := callee.missing(caller.digest()), callee.digest()
	if lossy && rng.IntN(8) == 0 {
		return 0
	}
	n := caller.offer(missing)
	push := caller.missing(digest)
	if lossy && rng.IntN(8) == 0 {
		return n
	}
	return n + callee.offer(push)
}

func (n *simNode) snapshot() string {
	var all []string
	for dev, list := range n.obs {
		for _, o := range list {
			all = append(all, dev+"/"+o.ID())
		}
	}
	slices.Sort(all)
	return strings.Join(all, ",")
}

// TestPropertyEnrollExchange: nodes accept enrollments against their own
// (possibly stale) copy of the device records, with skewed clocks, the
// same app retrying on other nodes, a leaked link used on several nodes,
// resets that reach the nodes in any order, a compromised node flooding
// observations, partitions and lost answers. After quiet (every node with
// the final device records, rounds over healed links) every node retains
// exactly the same observations — those Retain picks from every
// observation ever made — and another round changes nothing.
func TestPropertyEnrollExchange(t *testing.T) {
	var stats [3]int
	defer func() {
		t.Logf("observations made %d, retained at the end %d, conflicts %d", stats[0], stats[1], stats[2])
	}()
	for seed := range uint64(60) {
		rng := mrand.New(mrand.NewPCG(seed, 99))
		nNodes := 2 + rng.IntN(4)
		keys := make([]obsNode, nNodes)
		nodes := make([]*simNode, nNodes)
		skew := make([]int64, nNodes)
		for i := range nodes {
			keys[i] = newObsNode()
			nodes[i] = &simNode{obs: map[string][]EnrollObs{}, cur: map[string]*InviteRef{}}
			skew[i] = int64(rng.IntN(600)) - 300
		}
		devices := []string{"d-1", "d-2", "d-3"}
		// The admin's invites per device, in order; expiries grow with each
		// reset (monotone: the current invite always ranks first).
		invites := map[string][]InviteRef{}
		next := 0
		newInvite := func(dev string) {
			next++
			inv := invite(next, int64(1000*next))
			invites[dev] = append(invites[dev], inv)
		}
		for _, d := range devices {
			newInvite(d)
		}
		var everything, forged []EnrollObs
		down := map[[2]int]bool{}
		clock := int64(1_000_000)
		evil := rng.IntN(3) == 0
		for step := range 400 {
			clock += int64(rng.IntN(50))
			switch r := rng.IntN(100); {
			case r < 15:
				// The admin's device record (current invite) reaches a node.
				d := devices[rng.IntN(len(devices))]
				list := invites[d]
				// Any version may arrive, but LWW never goes back.
				i := rng.IntN(len(nodes))
				pos := slices.IndexFunc(list, func(x InviteRef) bool { return nodes[i].cur[d] != nil && x.Expires == nodes[i].cur[d].Expires })
				j := pos + 1 + rng.IntN(len(list)-pos)
				if j > len(list) {
					j = len(list)
				}
				if j > 0 && j-1 > pos {
					inv := list[j-1]
					nodes[i].setCurrent(d, &inv)
				}
			case r < 20:
				newInvite(devices[rng.IntN(len(devices))]) // a reset
			case r < 50:
				// An app enrolls on a node against that node's copy (a
				// retry of an earlier app, a leaked link, or a new app).
				i := rng.IntN(len(nodes))
				d := devices[rng.IntN(len(devices))]
				cur := nodes[i].cur[d]
				if cur == nil {
					continue
				}
				st := ComputeEnrollment(nodes[i].obs[d], cur)
				k := devKey(rng.IntN(6))
				if st.InForce != nil && !bytes.Equal(st.InForce.DeviceKey, k) {
					continue // invite_used
				}
				if st.InForce != nil {
					continue // the same app retrying: the same answer
				}
				o := keys[i].obs(d, k, *cur, clock+skew[i])
				everything = append(everything, o)
				nodes[i].offer([]EnrollObs{o})
			case r < 55 && evil:
				// The compromised node 0 signs whatever it likes.
				d := devices[rng.IntN(len(devices))]
				var o EnrollObs
				if rng.IntN(2) == 0 {
					o = keys[0].obs(d, devKey(100+rng.IntN(50)), invite(9000+rng.IntN(30), int64(rng.IntN(1<<40))), clock+int64(rng.IntN(1<<30))-1<<29)
				} else if l := invites[d]; len(l) > 0 {
					o = keys[0].obs(d, devKey(100+rng.IntN(50)), l[rng.IntN(len(l))], clock-int64(rng.IntN(10000)))
				}
				forged = append(forged, o)
				nodes[0].offer([]EnrollObs{o})
			case r < 65:
				a, b := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				down[[2]int{min(a, b), max(a, b)}] = rng.IntN(2) == 0
			default:
				a, b := rng.IntN(len(nodes)), rng.IntN(len(nodes))
				if a == b || down[[2]int{min(a, b), max(a, b)}] {
					continue
				}
				simRound(rng, nodes[a], nodes[b], true)
			}
			_ = step
			for _, n := range nodes {
				for d, list := range n.obs {
					if len(list) > (EnrollInvitesPerDevice+1)*EnrollKeysPerInvite {
						t.Fatalf("seed %d: %d observations of %s held", seed, len(list), d)
					}
				}
			}
		}
		// Quiet: the final records everywhere, rounds until nothing moves.
		for _, n := range nodes {
			for _, d := range devices {
				l := invites[d]
				inv := l[len(l)-1]
				n.setCurrent(d, &inv)
			}
		}
		settled := false
		for range 50 {
			moved := 0
			for i := range nodes {
				for j := range nodes {
					if i != j {
						moved += simRound(rng, nodes[i], nodes[j], false)
					}
				}
			}
			if moved == 0 {
				settled = true
				break
			}
		}
		if !settled {
			t.Fatalf("seed %d: rounds do not settle", seed)
		}
		// Every honest observation counts; a forged one only if a node
		// still holds it (the compromised node may drop its own, e.g. one
		// for an invite it does not hold yet that ranks below its forged
		// ones; honest nodes keep theirs: they hold the invite they made
		// them with, and it stays current until a newer one comes).
		held := map[string]bool{}
		for _, n := range nodes {
			for id := range n.digest() {
				held[id] = true
			}
		}
		for _, o := range forged {
			if held[o.ID()] {
				everything = append(everything, o)
			}
		}
		want := &simNode{obs: map[string][]EnrollObs{}, cur: nodes[0].cur}
		want.offer(everything)
		for i, n := range nodes {
			if n.snapshot() != want.snapshot() {
				t.Fatalf("seed %d: node %d retains\n%s\nwant (Retain of everything)\n%s", seed, i, n.snapshot(), want.snapshot())
			}
			for j, m := range nodes {
				if i != j && len(n.missing(m.digest())) != 0 {
					t.Fatalf("seed %d: node %d still offers node %d something", seed, i, j)
				}
			}
		}
		stats[0] += len(everything)
		stats[1] += len(strings.Split(want.snapshot(), ","))
		// Every node computes the same enrollments.
		for _, d := range devices {
			ref := ComputeEnrollment(nodes[0].obs[d], nodes[0].cur[d])
			if ref.Conflict {
				stats[2]++
			}
			for _, n := range nodes[1:] {
				st := ComputeEnrollment(n.obs[d], n.cur[d])
				if (st.InForce == nil) != (ref.InForce == nil) || st.InForce != nil && st.InForce.ID() != ref.InForce.ID() ||
					st.Conflict != ref.Conflict || len(st.Superseded) != len(ref.Superseded) {
					t.Fatalf("seed %d: nodes compute different enrollments of %s", seed, d)
				}
			}
		}
	}
}
