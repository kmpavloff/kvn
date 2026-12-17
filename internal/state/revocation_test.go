package state

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// permutations calls f with every order of recs (len(recs) <= 7).
func permutations(recs []Record, f func([]Record)) {
	var rec func(int)
	b := append([]Record{}, recs...)
	rec = func(i int) {
		if i == len(b) {
			f(append([]Record{}, b...))
			return
		}
		for j := i; j < len(b); j++ {
			b[i], b[j] = b[j], b[i]
			rec(i + 1)
			b[i], b[j] = b[j], b[i]
		}
	}
	rec(0)
}

// everyOrder applies recs to fresh replicas in every order, one Apply per
// record (records refused for an unknown author are applied again at the
// end, as sync would deliver them), and once as a single ApplyAll.
func everyOrder(root ed25519.PublicKey, recs []Record) []*Replica {
	var out []*Replica
	permutations(recs, func(p []Record) {
		r := NewReplica(root)
		var later []Record
		for _, x := range p {
			if _, err := r.Apply(x); errors.Is(err, ErrUnknownAuthor) {
				later = append(later, x)
			}
		}
		for _, x := range later {
			r.Apply(x)
		}
		out = append(out, r)
	})
	r := NewReplica(root)
	r.ApplyAll(recs)
	return append(out, r)
}

func dump(recs []Record) string {
	var b strings.Builder
	for _, r := range recs {
		fmt.Fprintf(&b, "  %s/%s v%d by %s del=%v %q\n", r.Kind, r.ID, r.Version.Wall, r.Author, r.Deleted, r.Payload)
	}
	return b.String()
}

func sameState(t testing.TB, what string, a, b *Replica) {
	t.Helper()
	if d := diffState(a, b); d != "" {
		t.Fatalf("%s: %s", what, d)
	}
}

type world struct {
	rootPub  ed25519.PublicKey
	rootPriv ed25519.PrivateKey
	clock    int64
}

func newWorld(t *testing.T) *world {
	w := &world{}
	w.rootPub, w.rootPriv = genKey(t)
	return w
}

func (w *world) next() HLC { w.clock += 10; return HLC{Wall: w.clock} }

func (w *world) rec(priv ed25519.PrivateKey, kind, id, payload string, deleted bool) Record {
	return signed(priv, kind, id, w.next(), payload, deleted)
}

func (w *world) grant(pub ed25519.PublicKey) Record {
	return adminRec(w.rootPriv, pub, w.next(), false)
}

func (w *world) revoke(pub ed25519.PublicKey) Record {
	return adminRec(w.rootPriv, pub, w.next(), true)
}

func (w *world) rootID() KeyID { return KeyIDOf(w.rootPub) }

// noneBy fails if any record by key is stored.
func noneBy(t *testing.T, r *Replica, key ed25519.PublicKey) {
	t.Helper()
	if got := r.AuthoredBy(KeyIDOf(key)); len(got) > 0 {
		t.Fatalf("records by %s in effect:\n%s", KeyIDOf(key), dump(got))
	}
}

// A record a revoked admin backdates before its revocation is refused, in
// every delivery order.
func TestBackdatedRecordByRevokedAdmin(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	legit := w.rec(aPriv, "client", "c1", "legit", false)
	revoke := w.revoke(aPub)
	// Backdated: a new key, and a newer version of an existing key, both
	// older than the revocation.
	forgedNew := signed(aPriv, "client", "c9", HLC{Wall: grant.Version.Wall + 1}, "forged", false)
	forgedOld := signed(aPriv, "client", "c1", HLC{Wall: legit.Version.Wall + 1}, "forged", false)
	for _, r := range everyOrder(w.rootPub, []Record{grant, legit, revoke, forgedNew, forgedOld}) {
		if got := r.Records(); len(got) != 1 || !got[0].Deleted {
			t.Fatalf("records in effect:\n%s", dump(got))
		}
	}
}

// A revoked admin cannot introduce a new admin key by backdating a grant,
// nor revoke another admin, in any order.
func TestBackdatedGrantByRevokedAdmin(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	bPub, _ := genKey(t)
	xPub, xPriv := genKey(t)
	grantA := w.grant(aPub)
	grantB := w.grant(bPub)
	revoke := w.revoke(aPub)
	forgedGrant := adminRec(aPriv, xPub, HLC{Wall: grantA.Version.Wall + 1}, false)
	byX := signed(xPriv, "client", "cx", HLC{Wall: grantA.Version.Wall + 2}, "x", false)
	forgedRevokeB := adminRec(aPriv, bPub, HLC{Wall: grantA.Version.Wall + 3}, true)
	for _, r := range everyOrder(w.rootPub, []Record{grantA, grantB, revoke, forgedGrant, byX, forgedRevokeB}) {
		if r.Granted(KeyIDOf(xPub)) || r.Granted(KeyIDOf(aPub)) || !r.Granted(KeyIDOf(bPub)) {
			t.Fatalf("granted: x=%v a=%v b=%v", r.Granted(KeyIDOf(xPub)), r.Granted(KeyIDOf(aPub)), r.Granted(KeyIDOf(bPub)))
		}
		noneBy(t, r, xPub)
	}
}

// A grant signed by a live, non-root admin is rejected, and so is every
// record of the key it names, in any order.
func TestGrantByAdminRejected(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	xPub, xPriv := genKey(t)
	grantA := w.grant(aPub)
	byA := w.rec(aPriv, "client", "ca", "a", false)
	grantX := adminRec(aPriv, xPub, w.next(), false)
	byX := w.rec(xPriv, "client", "cx", "x", false)
	for _, r := range everyOrder(w.rootPub, []Record{grantA, byA, grantX, byX}) {
		if r.Granted(KeyIDOf(xPub)) || !r.Granted(KeyIDOf(aPub)) {
			t.Fatal("wrong grants")
		}
		if _, ok := r.Get(KindAdmin, string(KeyIDOf(xPub))); ok {
			t.Fatal("grant by an admin stored")
		}
		if _, ok := r.Get("client", "ca"); !ok {
			t.Fatal("record of the granted admin lost")
		}
		noneBy(t, r, xPub)
	}
}

// A replica that accepted an admin's records before the revocation drops
// them when the revocation arrives; the root's own records stay.
func TestRecordsDroppedOnRevocation(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	rootRec := w.rec(w.rootPriv, "client", "c0", "root", false)
	a1 := w.rec(aPriv, "client", "c1", "a", false)
	a2 := w.rec(aPriv, "device", "d1", "", true)
	r := NewReplica(w.rootPub)
	if _, errs := r.ApplyAll([]Record{grant, rootRec, a1, a2}); len(errs) > 0 {
		t.Fatal(errs)
	}
	if changed, err := r.Apply(w.revoke(aPub)); !changed || err != nil {
		t.Fatalf("revoke: %v %v", changed, err)
	}
	noneBy(t, r, aPub)
	if _, ok := r.Get("client", "c0"); !ok {
		t.Fatal("root record dropped")
	}
	if _, err := r.Apply(a1); !errors.Is(err, ErrRevoked) {
		t.Fatalf("record of a revoked admin: %v", err)
	}
}

// A revoked key cannot be granted again (SignGrant and the replica refuse
// it), and the tombstone wins through sync over a newer live grant held by
// a replica that never saw the revocation.
func TestRegrantRejected(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	revoke := w.revoke(aPub)
	regrant := w.grant(aPub) // newer than the revocation
	byA := w.rec(aPriv, "client", "c1", "a", false)

	x := NewReplica(w.rootPub) // never saw the revocation
	if _, errs := x.ApplyAll([]Record{grant, regrant, byA}); len(errs) > 0 {
		t.Fatal(errs)
	}
	y := NewReplica(w.rootPub)
	y.ApplyAll([]Record{grant, revoke})
	if _, err := y.Apply(regrant); !errors.Is(err, ErrRevoked) {
		t.Fatalf("re-grant: %v", err)
	}
	if _, err := y.SignGrant(w.rootPriv, aPub); !errors.Is(err, ErrRevoked) {
		t.Fatalf("SignGrant of a revoked key: %v", err)
	}
	syncAll(t, []*Replica{x, y})
	sameState(t, "after sync", x, y)
	if g, _ := x.Get(KindAdmin, string(KeyIDOf(aPub))); !g.Deleted {
		t.Fatal("newer live grant beat the revocation")
	}
	noneBy(t, x, aPub)
}

// Records re-signed by the root survive the revocation of their author,
// whatever the order of the tombstone, the re-signed copies and the
// originals.
func TestResignedRecordsSurvive(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	c1 := w.rec(aPriv, "client", "c1", "one", false)
	c2 := w.rec(aPriv, "client", "c2", "", true)
	d1 := w.rec(aPriv, "device", "d1", "dev", false)
	base := []Record{grant, c1, c2, d1}
	m := NewReplica(w.rootPub)
	m.ApplyAll(base)
	_, aPriv2 := genKey(t)
	if _, err := m.PlanRevoke(aPriv2, KeyIDOf(aPub), false); !errors.Is(err, ErrNotRoot) {
		t.Fatalf("plan by a non-root key: %v", err)
	}
	plan, err := m.PlanRevoke(w.rootPriv, KeyIDOf(aPub), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 4 || !plan[0].Deleted || plan[0].Kind != KindAdmin {
		t.Fatalf("plan:\n%s", dump(plan))
	}
	if _, errs := m.ApplyAll(plan); len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, k := range []string{"c1", "c2"} {
		if rec, ok := m.Get("client", k); !ok || rec.Author != w.rootID() {
			t.Fatalf("client/%s not re-signed: %+v", k, rec)
		}
	}
	if rec, ok := m.Get("device", "d1"); !ok || rec.Author != w.rootID() || string(rec.Payload) != "dev" {
		t.Fatalf("device/d1 not re-signed: %+v", rec)
	}
	all := append(append([]Record{}, base...), plan...)
	for _, x := range everyOrder(w.rootPub, all) {
		sameState(t, "every order", m, x)
	}
}

// With discard, the revoked key's records disappear; records of others
// stay.
func TestRevokeDiscard(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	root1 := w.rec(w.rootPriv, "client", "c0", "root", false)
	a1 := w.rec(aPriv, "client", "c1", "a", false)
	m := NewReplica(w.rootPub)
	m.ApplyAll([]Record{grant, root1, a1})
	plan, err := m.PlanRevoke(w.rootPriv, KeyIDOf(aPub), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || len(m.AuthoredBy(KeyIDOf(aPub))) != 1 {
		t.Fatalf("plan:\n%s", dump(plan))
	}
	for _, x := range everyOrder(w.rootPub, []Record{grant, root1, a1, plan[0]}) {
		noneBy(t, x, aPub)
		if _, ok := x.Get("client", "c0"); !ok {
			t.Fatal("record of the root dropped")
		}
	}
	if _, err := m.PlanRevoke(w.rootPriv, w.rootID(), false); err == nil {
		t.Fatal("plan to revoke the root key")
	}
}

// With a choice of what to keep, exactly the chosen records survive,
// re-signed by the root, in every order of the tombstone, the copies and
// the originals; the rest disappears as with discard.
func TestRevokeKeepSome(t *testing.T) {
	w := newWorld(t)
	aPub, aPriv := genKey(t)
	grant := w.grant(aPub)
	n1 := w.rec(aPriv, "node", "n1", "server", false)
	c1 := w.rec(aPriv, "client", "c1", "person", false)
	d1 := w.rec(aPriv, "device", "d1", "", true)
	base := []Record{grant, n1, c1, d1}
	m := NewReplica(w.rootPub)
	m.ApplyAll(base)
	var asked []string
	plan, err := m.PlanRevokeKeep(w.rootPriv, KeyIDOf(aPub), func(r Record) bool {
		asked = append(asked, r.Kind+"/"+r.ID)
		return r.Kind != "client"
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, " ") != "client/c1 device/d1 node/n1" || len(plan) != 3 || !plan[0].Deleted || plan[0].Kind != KindAdmin {
		t.Fatalf("asked %v, plan:\n%s", asked, dump(plan))
	}
	m.ApplyAll(plan)
	all := append(append([]Record{}, base...), plan...)
	for _, x := range everyOrder(w.rootPub, all) {
		sameState(t, "every order", m, x)
		noneBy(t, x, aPub)
		if _, ok := x.Get("client", "c1"); ok {
			t.Fatal("client/c1 kept")
		}
		if r, ok := x.Get("node", "n1"); !ok || r.Author != w.rootID() || string(r.Payload) != "server" {
			t.Fatalf("node/n1: %+v", r)
		}
		if r, ok := x.Get("device", "d1"); !ok || !r.Deleted || r.Author != w.rootID() {
			t.Fatalf("device/d1: %+v", r)
		}
	}
}

// syncAll runs anti-entropy between every pair until nothing changes.
func syncAll(t testing.TB, reps []*Replica) {
	t.Helper()
	if err := syncSettle(reps); err != nil {
		t.Fatal(err)
	}
}
