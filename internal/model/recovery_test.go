package model

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"testing"

	"kvn/internal/state"
)

func sign(t *testing.T, rep *state.Replica, priv ed25519.PrivateKey, kind, id string, v any, deleted bool) state.Record {
	t.Helper()
	var b []byte
	if v != nil {
		b, _ = json.Marshal(v)
	}
	r := state.Record{Kind: kind, ID: id, Version: rep.Clock.Now(), Payload: b, Deleted: deleted}
	r.Sign(priv)
	if _, err := rep.Apply(r); err != nil {
		t.Fatal(err)
	}
	return r
}

// End to end with the real record types: the node vouches for a new admin,
// which can then manage clients; the cluster setting is honoured.
func TestRootRecovery(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(rootPub)
	rep.Voucher = Recovery{}
	cid := rep.ClusterID()
	nid := string(state.KeyIDOf(nodePub))
	cert := sign(t, rep, rootPriv, KindNode, nid, Node{Name: "n1", Address: "203.0.113.1", NodeKey: nodePub, Status: NodeActive}, false)
	sign(t, rep, rootPriv, KindCluster, cid, Cluster{Name: "c"}, false)

	if set, err := ClusterSettings(rep.Get, cid); err != nil || set.RootRecoveryDisabled {
		t.Fatalf("default setting: %+v %v", set, err)
	}
	v, err := VouchAdmin(cert, nodePriv, newPub, rep.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Apply(v); err != nil {
		t.Fatalf("vouched admin rejected: %v", err)
	}
	sign(t, rep, newPriv, KindClient, "c-1", Client{Name: "a", Status: ClientPaused}, false)

	admins := Admins(rep)
	if len(admins) != 2 || !admins[0].Root || admins[1].VouchedBy != nid || admins[1].ID != string(state.KeyIDOf(newPub)) {
		t.Fatalf("admins = %+v", admins)
	}

	// A node record of another node is not a certificate for this key.
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := (Recovery{}).CertifiedKey(cert, state.KeyIDOf(otherPub)); err == nil {
		t.Fatal("foreign certificate accepted")
	}
	_ = otherPriv

	// Disabled, keeping the recovered admin: it still works, a new vouch fails.
	sign(t, rep, newPriv, KindCluster, cid, Cluster{Name: "c", RootRecoveryDisabled: true,
		RecoveredAdmins: []string{string(state.KeyIDOf(newPub))}}, false)
	thirdPub, _, _ := ed25519.GenerateKey(rand.Reader)
	v3, _ := VouchAdmin(cert, nodePriv, thirdPub, rep.Clock.Now())
	if _, err := rep.Apply(v3); !errors.Is(err, state.ErrBadVoucher) {
		t.Fatalf("vouch while disabled: %v", err)
	}
	// A fresh replica given everything agrees.
	fresh := state.NewReplica(rootPub)
	fresh.Voucher = Recovery{}
	if _, errs := fresh.ApplyAll(rep.Missing(nil)); len(errs) != 0 {
		t.Fatalf("fresh replica: %v", errs)
	}
	if len(fresh.Digest()) != len(rep.Digest()) {
		t.Fatal("fresh replica differs")
	}
	if err := (Recovery{}).Admit(fresh.Get, cid, state.KeyID(nid), state.KeyIDOf(thirdPub)); !errors.Is(err, ErrRootRecoveryDisabled) {
		t.Fatalf("admit: %v", err)
	}
}

type recoveryWorld struct {
	t                  *testing.T
	rootPub            ed25519.PublicKey
	rootPriv, nodePriv ed25519.PrivateKey
	nodePub            ed25519.PublicKey
	nid, cid           string
	rep                *state.Replica // long-lived replica that saw everything in order
	cert               state.Record
}

func newRecoveryWorld(t *testing.T) *recoveryWorld {
	w := &recoveryWorld{t: t}
	w.rootPub, w.rootPriv, _ = ed25519.GenerateKey(rand.Reader)
	w.nodePub, w.nodePriv, _ = ed25519.GenerateKey(rand.Reader)
	w.rep = w.newReplica()
	w.cid = w.rep.ClusterID()
	w.nid = string(state.KeyIDOf(w.nodePub))
	w.cert = sign(t, w.rep, w.rootPriv, KindNode, w.nid, w.node("a.example"), false)
	sign(t, w.rep, w.rootPriv, KindCluster, w.cid, Cluster{Name: "c"}, false)
	return w
}

func (w *recoveryWorld) newReplica() *state.Replica {
	r := state.NewReplica(w.rootPub)
	r.Voucher = Recovery{}
	return r
}

func (w *recoveryWorld) node(addr string) Node {
	return Node{Name: "n1", Address: addr, NodeKey: w.nodePub, Status: NodeActive}
}

func (w *recoveryWorld) vouch(pub ed25519.PublicKey) state.Record {
	v, err := VouchAdmin(w.cert, w.nodePriv, pub, w.rep.Clock.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// fresh applies the long-lived replica's records to new replicas in many
// orders and checks they all end up identical to each other; it returns
// one of them.
func (w *recoveryWorld) fresh() *state.Replica {
	w.t.Helper()
	all := w.rep.Missing(nil)
	var first *state.Replica
	for i := range 30 {
		mrand.Shuffle(len(all), func(a, b int) { all[a], all[b] = all[b], all[a] })
		r := w.newReplica()
		r.ApplyAll(all)
		if i == 0 {
			first = r
			continue
		}
		if len(r.Missing(first.Digest())) != 0 || len(first.Missing(r.Digest())) != 0 {
			w.t.Fatal("delivery order changed the result")
		}
	}
	return first
}

func hasAdmin(r *state.Replica, pub ed25519.PublicKey) bool {
	_, ok := r.Get(state.KindAdmin, string(state.KeyIDOf(pub)))
	return ok
}

// A removed node (tombstoned node record) cannot vouch any more, in any
// delivery order; admins it vouched for earlier survive only if listed.
func TestRecoveryRemovedNode(t *testing.T) {
	w := newRecoveryWorld(t)
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := w.rep.Apply(w.vouch(oldPub)); err != nil {
		t.Fatal(err)
	}
	sign(t, w.rep, oldPriv, KindClient, "c-1", Client{Name: "a", Status: ClientActive}, false)

	// The root removes the node and keeps the admin it vouched for.
	sign(t, w.rep, w.rootPriv, KindNode, w.nid, nil, true)
	sign(t, w.rep, w.rootPriv, KindCluster, w.cid, Cluster{Name: "c", RecoveredAdmins: []string{string(state.KeyIDOf(oldPub))}}, false)

	// The removed node (still holding its key and old certificate) vouches again.
	evilPub, _, _ := ed25519.GenerateKey(rand.Reader)
	evil := w.vouch(evilPub)
	if _, err := w.rep.Apply(evil); !errors.Is(err, state.ErrBadVoucher) || !errors.Is(err, ErrVoucherRemoved) {
		t.Fatalf("vouch by removed node: %v", err)
	}
	// Fresh replicas: the listed admin and its records are there, the
	// new vouch is refused whatever the order (also when the vouch is in
	// the same batch as the tombstone).
	fr := w.fresh()
	if !hasAdmin(fr, oldPub) {
		t.Fatal("listed admin lost on a fresh replica")
	}
	if _, ok := fr.Get(KindClient, "c-1"); !ok {
		t.Fatal("listed admin's record lost on a fresh replica")
	}
	for range 30 {
		batch := append(w.rep.Missing(nil), evil)
		mrand.Shuffle(len(batch), func(a, b int) { batch[a], batch[b] = batch[b], batch[a] })
		r := w.newReplica()
		r.ApplyAll(batch)
		if hasAdmin(r, evilPub) {
			t.Fatal("removed node's vouch accepted on a fresh replica")
		}
	}
}

// What still diverges: a node removed without listing (or revoking) the
// admins it vouched for. The long-lived replica keeps them, a fresh one
// refuses them. The CLI always lists or revokes them on "server remove".
func TestRecoveryRemovedNodeUnlistedDiverges(t *testing.T) {
	w := newRecoveryWorld(t)
	oldPub, _, _ := ed25519.GenerateKey(rand.Reader)
	w.rep.Apply(w.vouch(oldPub))
	sign(t, w.rep, w.rootPriv, KindNode, w.nid, nil, true)
	if !hasAdmin(w.rep, oldPub) {
		t.Fatal("long-lived replica dropped the admin")
	}
	if hasAdmin(w.fresh(), oldPub) {
		t.Fatal("fresh replica admitted an unlisted admin of a removed node")
	}
}

// An admin that re-signed its own voucher's node record, or removed that
// node itself, stays verifiable on fresh replicas: the node record waits
// for the admin, so the replica has no record for the node when it
// decides on the vouch.
func TestRecoveryAdminSignsVoucherNode(t *testing.T) {
	w := newRecoveryWorld(t)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	w.rep.Apply(w.vouch(newPub))
	sign(t, w.rep, newPriv, KindNode, w.nid, w.node("b.example"), false)
	if fr := w.fresh(); !hasAdmin(fr, newPub) {
		t.Fatal("admin lost after re-signing its voucher's node record")
	}
	sign(t, w.rep, newPriv, KindNode, w.nid, nil, true)
	fr := w.fresh()
	if !hasAdmin(fr, newPub) {
		t.Fatal("admin lost after removing its own voucher node")
	}
	if n, _ := fr.Get(KindNode, w.nid); !n.Deleted {
		t.Fatal("node tombstone not applied")
	}
	// Afterwards that node cannot vouch.
	p, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := fr.Apply(w.vouch(p)); err == nil {
		t.Fatal("removed node vouched")
	}
}
