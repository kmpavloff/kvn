package state

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"testing"
)

// testVoucher: a certificate is a "node" record whose payload is the raw
// node key; recovery is off while a "cluster" record with payload "off"
// exists, except for admin IDs listed after "off:".
type testVoucher struct{}

func (testVoucher) CertifiedKey(cert Record, author KeyID) (ed25519.PublicKey, error) {
	if cert.Kind != "node" || cert.ID != string(author) || cert.Deleted {
		return nil, errors.New("not a node certificate")
	}
	return ed25519.PublicKey(cert.Payload), nil
}

func (testVoucher) Admit(get func(kind, id string) (Record, bool), clusterID string, node, id KeyID) error {
	c, ok := get("cluster", clusterID)
	if n, ok2 := get("node", string(node)); ok2 && n.Deleted && !(ok && string(c.Payload) == "keep:"+string(id)) {
		return errors.New("node removed")
	}
	if !ok || c.Deleted {
		return nil
	}
	switch p := string(c.Payload); {
	case p == "off":
		return errors.New("recovery disabled")
	case p == "off:"+string(id):
		return nil
	case len(p) >= 3 && p[:3] == "off":
		return errors.New("recovery disabled")
	}
	return nil
}

func vouched(t *testing.T, nodePriv ed25519.PrivateKey, cert Record, pub ed25519.PublicKey, v HLC) Record {
	t.Helper()
	cb, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	r := Record{Kind: KindAdmin, ID: string(KeyIDOf(pub)), Version: v, Payload: append(append([]byte{}, pub...), cb...)}
	r.Sign(nodePriv)
	return r
}

type recoveryFixture struct {
	rootPub   ed25519.PublicKey
	rootPriv  ed25519.PrivateKey
	nodePub   ed25519.PublicKey
	nodePriv  ed25519.PrivateKey
	cert      Record
	newPub    ed25519.PublicKey
	newPriv   ed25519.PrivateKey
	clusterID string
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	f := &recoveryFixture{}
	f.rootPub, f.rootPriv = genKey(t)
	f.nodePub, f.nodePriv = genKey(t)
	f.newPub, f.newPriv = genKey(t)
	f.cert = signed(f.rootPriv, "node", string(KeyIDOf(f.nodePub)), HLC{Wall: 10}, string(f.nodePub), false)
	f.clusterID = string(KeyIDOf(f.rootPub))
	return f
}

func (f *recoveryFixture) replica() *Replica {
	r := NewReplica(f.rootPub)
	r.Voucher = testVoucher{}
	return r
}

func TestVouchedAdmin(t *testing.T) {
	f := newRecoveryFixture(t)
	rep := f.replica()
	rec := vouched(t, f.nodePriv, f.cert, f.newPub, HLC{Wall: 20})
	byNew := signed(f.newPriv, "client", "c1", HLC{Wall: 30}, "paused", false)

	// Without a Voucher (or with a tampered record) nothing is accepted.
	plain := NewReplica(f.rootPub)
	if _, err := plain.Apply(rec); !errors.Is(err, ErrBadVoucher) {
		t.Fatalf("no voucher: %v", err)
	}
	tampered := rec
	tampered.Payload = append([]byte{}, rec.Payload...)
	tampered.Payload[len(tampered.Payload)-3] ^= 1
	if _, err := rep.Apply(tampered); err == nil {
		t.Fatal("tampered vouched record accepted")
	}

	// The certificate alone (no node record in the replica) is enough,
	// and the new admin's records follow.
	n, errs := rep.ApplyAll([]Record{byNew, rec})
	if n != 2 || len(errs) != 0 {
		t.Fatalf("applied=%d errs=%v", n, errs)
	}

	// The node key is not an admin: it can only vouch, not sign records
	// or revoke admins.
	if _, err := rep.Apply(signed(f.nodePriv, "client", "c2", HLC{Wall: 40}, "x", false)); !errors.Is(err, ErrUnknownAuthor) {
		t.Fatalf("node-signed client record: %v", err)
	}
	revoke := Record{Kind: KindAdmin, ID: string(KeyIDOf(f.newPub)), Version: HLC{Wall: 41}, Deleted: true, Payload: f.newPub}
	revoke.Sign(f.nodePriv)
	if _, err := rep.Apply(revoke); !errors.Is(err, ErrUnknownAuthor) {
		t.Fatalf("node-signed revocation: %v", err)
	}

	// The vouched admin cannot revoke the root key; the root can revoke it.
	rootRevoke := Record{Kind: KindAdmin, ID: f.clusterID, Version: HLC{Wall: 42}, Deleted: true, Payload: f.rootPub}
	rootRevoke.Sign(f.newPriv)
	if _, err := rep.Apply(rootRevoke); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("root revocation: %v", err)
	}
	if _, err := rep.Apply(adminRec(f.rootPriv, f.newPub, HLC{Wall: 50}, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Apply(signed(f.newPriv, "client", "c1", HLC{Wall: 60}, "active", false)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked vouched admin: %v", err)
	}
	// Replaying the vouched record does not resurrect it (older).
	if changed, err := rep.Apply(rec); changed || err != nil {
		t.Fatalf("replayed vouch: changed=%v err=%v", changed, err)
	}
}

func TestVouchedAdminBadCertificates(t *testing.T) {
	f := newRecoveryFixture(t)
	strangerPub, strangerPriv := genKey(t)
	_ = strangerPub
	cases := map[string]struct {
		rec  Record
		want error
	}{
		// Certificate signed by someone who is not an admin.
		"stranger cert": {vouched(t, f.nodePriv, signed(strangerPriv, "node", string(KeyIDOf(f.nodePub)), HLC{Wall: 10}, string(f.nodePub), false), f.newPub, HLC{Wall: 20}), ErrUnknownAuthor},
		// Certificate of another node.
		"other node": {vouched(t, strangerPriv, f.cert, f.newPub, HLC{Wall: 20}), ErrBadVoucher},
		// Certificate that is not a node record.
		"not a node": {vouched(t, f.nodePriv, signed(f.rootPriv, "client", string(KeyIDOf(f.nodePub)), HLC{Wall: 10}, string(f.nodePub), false), f.newPub, HLC{Wall: 20}), ErrBadVoucher},
		// Forged certificate.
		"forged cert": {func() Record {
			c := f.cert
			c.Payload = strangerPub
			return vouched(t, f.nodePriv, c, f.newPub, HLC{Wall: 20})
		}(), ErrBadVoucher},
	}
	for name, c := range cases {
		rep := f.replica()
		_, errs := rep.ApplyAll([]Record{c.rec})
		if len(errs) != 1 || !errors.Is(errs[0], c.want) {
			t.Errorf("%s: errs=%v, want %v", name, errs, c.want)
		}
	}
	// An admin-signed admin record must carry exactly the key.
	long := Record{Kind: KindAdmin, ID: string(KeyIDOf(f.newPub)), Version: HLC{Wall: 5}, Payload: append(append([]byte{}, f.newPub...), '{', '}')}
	long.Sign(f.rootPriv)
	if _, err := f.replica().Apply(long); !errors.Is(err, ErrBadAdmin) {
		t.Fatalf("long admin payload from root: %v", err)
	}
	// A certificate signed by an admin after its revocation is rejected.
	adminPub, adminPriv := genKey(t)
	rep := f.replica()
	rep.ApplyAll([]Record{adminRec(f.rootPriv, adminPub, HLC{Wall: 1}, false), adminRec(f.rootPriv, adminPub, HLC{Wall: 5}, true)})
	late := signed(adminPriv, "node", string(KeyIDOf(f.nodePub)), HLC{Wall: 9}, string(f.nodePub), false)
	if _, err := rep.Apply(vouched(t, f.nodePriv, late, f.newPub, HLC{Wall: 20})); !errors.Is(err, ErrRevoked) {
		t.Fatalf("cert after revocation: %v", err)
	}
}

// The cluster setting is checked against the batch's own records,
// whatever order they arrive in, so replicas agree.
func TestVouchedAdminSettingOrderIndependent(t *testing.T) {
	f := newRecoveryFixture(t)
	rec := vouched(t, f.nodePriv, f.cert, f.newPub, HLC{Wall: 20})
	byNew := signed(f.newPriv, "client", "c1", HLC{Wall: 30}, "x", false)
	for _, tc := range []struct {
		setting string
		admit   bool
	}{
		{"on", true},
		{"off", false},
		{"off:" + string(KeyIDOf(f.newPub)), true}, // kept explicitly
	} {
		// The setting record is newer than the vouch: a replica that saw
		// the vouch first would otherwise keep it.
		setting := signed(f.rootPriv, "cluster", f.clusterID, HLC{Wall: 25}, tc.setting, false)
		batch := []Record{f.cert, rec, byNew, setting}
		var first Digest
		for i := range 20 {
			rand.Shuffle(len(batch), func(a, b int) { batch[a], batch[b] = batch[b], batch[a] })
			rep := f.replica()
			rep.ApplyAll(batch)
			_, admitted := rep.Get(KindAdmin, string(KeyIDOf(f.newPub)))
			if admitted != tc.admit {
				t.Fatalf("setting %s: admitted=%v", tc.setting, admitted)
			}
			if i == 0 {
				first = rep.Digest()
			} else if len(rep.Digest()) != len(first) {
				t.Fatalf("setting %s: order changed the result", tc.setting)
			}
		}
	}

	// A setting signed by the vouched admin itself does not lock it out of
	// a fresh replica: it is applied after the vouch it depends on.
	rep := f.replica()
	selfOff := signed(f.newPriv, "cluster", f.clusterID, HLC{Wall: 35}, "off", false)
	if n, errs := rep.ApplyAll([]Record{selfOff, f.cert, rec}); n != 3 || len(errs) != 0 {
		t.Fatalf("applied=%d errs=%v", n, errs)
	}
	// ...but a later vouch is refused.
	otherPub, _ := genKey(t)
	if _, err := rep.Apply(vouched(t, f.nodePriv, f.cert, otherPub, HLC{Wall: 40})); !errors.Is(err, ErrBadVoucher) {
		t.Fatalf("vouch while disabled: %v", err)
	}
}

// The replica hands the vouching node to Admit; a node tombstone in the
// same batch is applied before the vouch is decided, in any order.
func TestVouchedAdminNodeRemovedOrderIndependent(t *testing.T) {
	f := newRecoveryFixture(t)
	nid := string(KeyIDOf(f.nodePub))
	rec := vouched(t, f.nodePriv, f.cert, f.newPub, HLC{Wall: 20})
	tomb := signed(f.rootPriv, "node", nid, HLC{Wall: 15}, "", true)
	keep := signed(f.rootPriv, "cluster", f.clusterID, HLC{Wall: 16}, "keep:"+string(KeyIDOf(f.newPub)), false)
	for _, tc := range []struct {
		batch []Record
		admit bool
	}{
		{[]Record{rec, tomb}, false},
		{[]Record{rec, tomb, keep}, true},
		{[]Record{rec}, true}, // no record for the node: the certificate stands
	} {
		for range 20 {
			b := append([]Record{}, tc.batch...)
			rand.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] })
			rep := f.replica()
			rep.ApplyAll(b)
			if _, ok := rep.Get(KindAdmin, string(KeyIDOf(f.newPub))); ok != tc.admit {
				t.Fatalf("batch of %d: admitted=%v, want %v", len(tc.batch), ok, tc.admit)
			}
		}
	}
}
