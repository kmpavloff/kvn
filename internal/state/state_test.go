package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func genKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signed(priv ed25519.PrivateKey, kind, id string, v HLC, payload string, deleted bool) Record {
	r := Record{Kind: kind, ID: id, Version: v, Payload: []byte(payload), Deleted: deleted}
	r.Sign(priv)
	return r
}

func adminRec(priv ed25519.PrivateKey, pub ed25519.PublicKey, v HLC, revoked bool) Record {
	r := Record{Kind: KindAdmin, ID: string(KeyIDOf(pub)), Version: v, Payload: pub, Deleted: revoked}
	r.Sign(priv)
	return r
}

func TestClockMonotonic(t *testing.T) {
	c := NewClock()
	prev := c.Now()
	for range 1000 {
		n := c.Now()
		if n.Compare(prev) <= 0 {
			t.Fatalf("clock went backwards: %v after %v", n, prev)
		}
		prev = n
	}
	c.Observe(HLC{Wall: prev.Wall + 1_000_000})
	if n := c.Now(); n.Wall < prev.Wall+1_000_000 {
		t.Fatalf("clock ignored observed timestamp: %v", n)
	}
}

func TestSignatureAndTamper(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	rep := NewReplica(rootPub)
	rec := signed(rootPriv, "client", "c1", HLC{Wall: 1}, "alice", false)

	tampered := rec
	tampered.Payload = []byte("mallory")
	if _, err := rep.Apply(tampered); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered record: got %v, want ErrBadSignature", err)
	}
	_, strangerPriv := genKey(t)
	if _, err := rep.Apply(signed(strangerPriv, "client", "c1", HLC{Wall: 1}, "x", false)); !errors.Is(err, ErrUnknownAuthor) {
		t.Fatalf("stranger record: got %v, want ErrUnknownAuthor", err)
	}
	if changed, err := rep.Apply(rec); err != nil || !changed {
		t.Fatalf("valid record: changed=%v err=%v", changed, err)
	}
	if changed, _ := rep.Apply(rec); changed {
		t.Fatal("duplicate record changed the replica")
	}
}

func TestLastWriterWinsConverges(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	v1 := signed(rootPriv, "client", "c1", HLC{Wall: 1}, "old", false)
	v2 := signed(rootPriv, "client", "c1", HLC{Wall: 2}, "new", false)
	del := signed(rootPriv, "client", "c2", HLC{Wall: 3}, "", true)
	c2 := signed(rootPriv, "client", "c2", HLC{Wall: 1}, "bob", false)

	a, b := NewReplica(rootPub), NewReplica(rootPub)
	for _, r := range []Record{v1, v2, c2, del} {
		a.Apply(r)
	}
	for _, r := range []Record{del, v2, c2, v1} {
		b.Apply(r)
	}
	for _, rep := range []*Replica{a, b} {
		got := rep.List("client")
		if len(got) != 1 || string(got[0].Payload) != "new" {
			t.Fatalf("replica did not converge: %+v", got)
		}
		if rec, ok := rep.Get("client", "c2"); !ok || !rec.Deleted {
			t.Fatal("tombstone lost")
		}
	}
}

// Only the root key grants admin keys; a granted key's records may arrive
// before the grant within a batch.
func TestAdminGrantOutOfOrder(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	pub2, priv2 := genKey(t)
	pub3, priv3 := genKey(t)

	rec2 := signed(priv2, "client", "c1", HLC{Wall: 30}, "alice", false)
	grant2 := adminRec(rootPriv, pub2, HLC{Wall: 10}, false)
	rep := NewReplica(rootPub)
	if _, err := rep.Apply(rec2); !errors.Is(err, ErrUnknownAuthor) {
		t.Fatalf("record before its grant: %v", err)
	}
	applied, errs := rep.ApplyAll([]Record{rec2, grant2})
	if applied != 2 || len(errs) != 0 {
		t.Fatalf("applied=%d errs=%v", applied, errs)
	}

	// An admin cannot grant another key, and that key's records are refused.
	byAdmin := adminRec(priv2, pub3, HLC{Wall: 20}, false)
	applied, errs = rep.ApplyAll([]Record{signed(priv3, "client", "c3", HLC{Wall: 40}, "x", false), byAdmin})
	if applied != 0 || len(errs) != 2 || !errors.Is(errs[0], ErrBadAdmin) || !errors.Is(errs[1], ErrUnknownAuthor) {
		t.Fatalf("grant by admin: applied=%d errs=%v", applied, errs)
	}
	// Nor revoke one.
	if _, err := rep.Apply(adminRec(priv2, pub2, HLC{Wall: 50}, true)); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("revocation by admin: %v", err)
	}
	// A self-issued admin record is rejected.
	if _, err := rep.Apply(adminRec(priv3, pub3, HLC{Wall: 40}, false)); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("self-issued admin: %v", err)
	}
	// An admin record whose ID does not match its key, or that names the
	// root key, is rejected.
	bad := Record{Kind: KindAdmin, ID: "deadbeef", Version: HLC{Wall: 50}, Payload: pub3}
	bad.Sign(rootPriv)
	if _, err := rep.Apply(bad); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("mismatched admin record: got %v", err)
	}
	if _, err := rep.Apply(adminRec(rootPriv, rootPub, HLC{Wall: 60}, false)); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("grant of the root key: got %v", err)
	}
	if !rep.Granted(KeyIDOf(pub2)) || rep.Granted(KeyIDOf(pub3)) || !rep.Granted(KeyIDOf(rootPub)) {
		t.Fatal("wrong grants")
	}
}

// Nothing a revoked admin signed is in effect, whatever its version, and a
// revocation beats any grant of the key.
func TestRevokedAdmin(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	pub2, priv2 := genKey(t)
	before := signed(priv2, "client", "c1", HLC{Wall: 15}, "before", false)
	after := signed(priv2, "client", "c2", HLC{Wall: 25}, "after", false)
	grant := adminRec(rootPriv, pub2, HLC{Wall: 10}, false)
	revoke := adminRec(rootPriv, pub2, HLC{Wall: 20}, true)
	regrant := adminRec(rootPriv, pub2, HLC{Wall: 30}, false)

	rep := NewReplica(rootPub)
	// The key is revoked in the same batch: its records are refused.
	_, errs := rep.ApplyAll([]Record{after, before, grant, revoke})
	if len(errs) != 2 {
		t.Fatalf("errs=%v", errs)
	}
	for _, err := range errs {
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("errs=%v", errs)
		}
	}
	if got := rep.Records(); len(got) != 1 || !got[0].Deleted {
		t.Fatalf("records = %s", dump(got))
	}
	// A replica that accepted the admin's records drops them on revocation.
	old := NewReplica(rootPub)
	old.ApplyAll([]Record{grant, before, after})
	if len(old.Records()) != 3 {
		t.Fatalf("records = %s", dump(old.Records()))
	}
	if n, err := old.Apply(revoke); !n || err != nil {
		t.Fatalf("revoke: %v %v", n, err)
	}
	sameState(t, "after revocation", rep, old)
	// A newer grant does not resurrect the admin.
	for _, r := range []*Replica{rep, old} {
		if _, err := r.Apply(regrant); !errors.Is(err, ErrRevoked) {
			t.Fatalf("re-grant: %v", err)
		}
		if _, err := r.Apply(after); !errors.Is(err, ErrRevoked) {
			t.Fatalf("revoked admin resurrected: %v", err)
		}
	}
}

func TestDigestSync(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	pub2, priv2 := genKey(t)
	a, b := NewReplica(rootPub), NewReplica(rootPub)

	a.Apply(adminRec(rootPriv, pub2, HLC{Wall: 1}, false))
	a.Apply(signed(priv2, "client", "c1", HLC{Wall: 2}, "from-a", false))
	a.Apply(signed(rootPriv, "node", "n1", HLC{Wall: 3}, "a-old", false))
	b.Apply(signed(rootPriv, "node", "n1", HLC{Wall: 4}, "b-new", false))
	b.Apply(signed(rootPriv, "client", "c9", HLC{Wall: 5}, "from-b", false))

	sync := func(from, to *Replica) {
		if _, errs := to.ApplyAll(from.Missing(to.Digest())); len(errs) != 0 {
			t.Fatalf("sync errors: %v", errs)
		}
	}
	sync(a, b)
	sync(b, a)

	if len(a.Missing(b.Digest())) != 0 || len(b.Missing(a.Digest())) != 0 {
		t.Fatal("replicas still differ after sync")
	}
	if n, _ := a.Get("node", "n1"); string(n.Payload) != "b-new" {
		t.Fatalf("a kept stale node record: %s", n.Payload)
	}
	if len(b.List("client")) != 2 || len(b.List(KindAdmin)) != 1 {
		t.Fatal("b is missing records")
	}
}

// Two different records with the same version and author (a signer
// reusing a version) are told apart by the stamp, so replicas converge.
func TestSameVersionDifferentContent(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	x := signed(rootPriv, "client", "c1", HLC{Wall: 7}, "x", false)
	y := signed(rootPriv, "client", "c1", HLC{Wall: 7}, "y", false)
	a, b := NewReplica(rootPub), NewReplica(rootPub)
	a.Apply(x)
	b.Apply(y)
	if a.Digest()["client/c1"] == b.Digest()["client/c1"] {
		t.Fatal("stamps of different records are equal")
	}
	syncAll(t, []*Replica{a, b})
	sameState(t, "after sync", a, b)
	c := NewReplica(rootPub)
	c.Apply(y)
	c.Apply(x)
	sameState(t, "other order", a, c)
}

func TestUsageMerge(t *testing.T) {
	a, b := NewUsageSet(), NewUsageSet()
	ka := UsageKey{Node: "n1", Device: "d1", Period: "2026-12"}
	kb := UsageKey{Node: "n2", Device: "d1", Period: "2026-12"}
	a.Add(ka, 100, 1000)
	a.Add(ka, 50, 500)
	b.Add(kb, 7, 70)

	exchange := func() {
		for k, u := range a.Snapshot() {
			b.Merge(k, u)
		}
		for k, u := range b.Snapshot() {
			a.Merge(k, u)
		}
	}
	exchange()
	exchange() // repeated merges must not double count
	want := Usage{Up: 157, Down: 1570}
	if got := a.Total("d1", "2026-12"); got != want {
		t.Fatalf("a total = %+v, want %+v", got, want)
	}
	if got := b.Total("d1", "2026-12"); got != want {
		t.Fatalf("b total = %+v, want %+v", got, want)
	}
	// A stale copy must not roll a counter back.
	a.Merge(ka, Usage{Up: 1, Down: 1})
	if got := a.Total("d1", "2026-12"); got != want {
		t.Fatalf("stale merge rolled back counter: %+v", got)
	}
}
