package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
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

func TestAdminDelegationOutOfOrder(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	pub2, priv2 := genKey(t)
	pub3, priv3 := genKey(t)

	// root -> admin2 -> admin3 -> record, delivered in reverse order.
	batch := []Record{
		signed(priv3, "client", "c1", HLC{Wall: 30}, "alice", false),
		adminRec(priv2, pub3, HLC{Wall: 20}, false),
		adminRec(rootPriv, pub2, HLC{Wall: 10}, false),
	}
	rep := NewReplica(rootPub)
	applied, errs := rep.ApplyAll(batch)
	if applied != 3 || len(errs) != 0 {
		t.Fatalf("applied=%d errs=%v", applied, errs)
	}

	// A self-issued admin record from an unknown key is rejected.
	pubX, privX := genKey(t)
	applied, errs = rep.ApplyAll([]Record{adminRec(privX, pubX, HLC{Wall: 40}, false)})
	if applied != 0 || len(errs) != 1 || !errors.Is(errs[0], ErrUnknownAuthor) {
		t.Fatalf("self-issued admin: applied=%d errs=%v", applied, errs)
	}

	// An admin record whose ID does not match its key is rejected.
	bad := Record{Kind: KindAdmin, ID: "deadbeef", Version: HLC{Wall: 50}, Payload: pubX}
	bad.Sign(rootPriv)
	if _, err := rep.Apply(bad); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("mismatched admin record: got %v", err)
	}
}

func TestRevokedAdmin(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	pub2, priv2 := genKey(t)
	before := signed(priv2, "client", "c1", HLC{Wall: 15}, "before", false)
	after := signed(priv2, "client", "c2", HLC{Wall: 25}, "after", false)
	grant := adminRec(rootPriv, pub2, HLC{Wall: 10}, false)
	revoke := adminRec(rootPriv, pub2, HLC{Wall: 20}, true)

	// A replica that only ever sees the revocation must still accept the
	// admin's earlier records and reject later ones.
	rep := NewReplica(rootPub)
	applied, errs := rep.ApplyAll([]Record{after, before, revoke})
	if applied != 2 || len(errs) != 1 || !errors.Is(errs[0], ErrRevoked) {
		t.Fatalf("applied=%d errs=%v", applied, errs)
	}
	if _, ok := rep.Get("client", "c1"); !ok {
		t.Fatal("pre-revocation record rejected")
	}
	// The older grant must not resurrect the admin.
	rep.Apply(grant)
	if _, err := rep.Apply(after); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked admin resurrected: %v", err)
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
