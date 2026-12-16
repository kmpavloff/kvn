package model

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"kvn/internal/state"
)

func rec(kind, id string, v any) state.Record {
	b, _ := json.Marshal(v)
	return state.Record{Kind: kind, ID: id, Payload: b}
}

func TestDecodeValidates(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	nid := string(state.KeyIDOf(pub))
	good := Node{Name: "n", Address: "1.2.3.4", NodeKey: pub, Status: NodeActive,
		VLESS: &VLESS{Port: 443, SNI: "a", Dest: "a:443", PublicKey: "k", ShortIDs: []string{"ab"}}}
	if e, err := Decode(rec(KindNode, nid, good)); err != nil || e.(*Node).Address != "1.2.3.4" {
		t.Fatalf("good node: %v", err)
	}
	if _, err := Decode(rec(KindNode, "other", good)); err == nil {
		t.Fatal("node id/key mismatch accepted")
	}
	bad := good
	bad.VLESS = &VLESS{Port: 443, SNI: "a", Dest: "a:443", PublicKey: "k", ShortIDs: []string{"xyz"}}
	if _, err := Decode(rec(KindNode, nid, bad)); err == nil {
		t.Fatal("bad short id accepted")
	}
	if _, err := Decode(rec(KindClient, "c-1", Client{Status: "weird"})); err == nil {
		t.Fatal("bad client status accepted")
	}
	if _, err := Decode(rec(KindDevice, "d-1", Device{ClientID: "c-1", VLESSUUID: NewUUID()})); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(rec(KindDevice, "d 1;rm", Device{ClientID: "c-1", VLESSUUID: NewUUID()})); err == nil {
		t.Fatal("unsafe id accepted")
	}
	if e, err := Decode(state.Record{Kind: KindDevice, ID: "d-1", Deleted: true}); err != nil || e != nil {
		t.Fatal("tombstone")
	}
	if e, err := Decode(rec("future-kind", "x", 1)); err != nil || e != nil {
		t.Fatal("unknown kinds must be ignored")
	}
	if e, err := Decode(rec(KindPeering, "0123456789abcdef", Peering{VLESSUUID: NewUUID()})); err != nil || e.(*Peering).VLESSUUID == "" {
		t.Fatalf("peering: %v", err)
	}
	if _, err := Decode(rec(KindPeering, "0123456789abcdef", Peering{VLESSUUID: "nope"})); err == nil {
		t.Fatal("bad peering uuid accepted")
	}
	for _, id := range []string{EnrollmentUserID, PeerUserID} {
		if _, err := Decode(rec(KindDevice, id, Device{ClientID: "c-1", VLESSUUID: NewUUID()})); err == nil {
			t.Fatalf("device with the reserved id %s accepted", id)
		}
	}
	if Period(mustTime("2026-12-31T23:59:59-01:00")) != "2027-01" {
		t.Fatal("period must be UTC")
	}
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// The view takes the peering record of its own cluster only.
func TestViewPeering(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(pub)
	sign := func(id, uuid string) {
		r := rec(KindPeering, id, Peering{VLESSUUID: uuid})
		r.Version = rep.Clock.Now()
		r.Sign(priv)
		if _, err := rep.Apply(r); err != nil {
			t.Fatal(err)
		}
	}
	sign("ffffffffffffffff", "11111111-1111-4111-8111-111111111111")
	if v, _ := NewView(rep); v.Peering != nil {
		t.Fatal("peering record of another cluster ID used")
	}
	sign(rep.ClusterID(), "22222222-2222-4222-8222-222222222222")
	if v, _ := NewView(rep); v.Peering == nil || v.Peering.VLESSUUID != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("peering = %+v", v.Peering)
	}
}

func TestParseNodeStatus(t *testing.T) {
	for in, want := range map[string]string{"active": NodeActive, "excluded": NodeExcluded, "disabled": NodeExcluded,
		"retiring": NodeRetiring, "draining": NodeRetiring} {
		if got, ok := ParseNodeStatus(in); !ok || got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	if _, ok := ParseNodeStatus("paused"); ok {
		t.Error("unknown status accepted")
	}
}

// Node tombstones (docs/M3.md, 7.3): one with the node's key keeps it
// verifiable, a compromised one has none (even if a key is put in), a key
// of another node is dropped, one without a payload (before M3.5) is
// neither.
func TestNodeTombstones(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(rootPub)
	sign := func(id string, payload any, deleted bool) state.Record {
		t.Helper()
		var b []byte
		if payload != nil {
			b, _ = json.Marshal(payload)
		}
		r := state.Record{Kind: KindNode, ID: id, Version: rep.Clock.Now(), Deleted: deleted, Payload: b}
		r.Sign(rootPriv)
		if _, err := rep.Apply(r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	key := func() (string, ed25519.PublicKey) {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		return string(state.KeyIDOf(pub)), pub
	}
	removed, kr := key()
	bad, kb := key()
	comp, kc := key()
	old, _ := key()
	live, kl := key()
	_, other := key()
	sign(removed, NodeTombstone{Name: "vps1", NodeKey: kr}, true)
	sign(bad, NodeTombstone{Name: "vps2", NodeKey: other}, true)
	sign(comp, NodeTombstone{Name: "vps3", NodeKey: kc, Compromised: true}, true)
	sign(old, nil, true)
	sign(live, Node{Name: "vps5", Address: "198.51.100.5", NodeKey: kl, Status: NodeActive}, false)
	_ = kb
	v, errs := NewView(rep)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(v.RemovedNodes) != 1 || v.RemovedNodes[removed] == nil || string(v.RemovedNodes[removed].NodeKey) != string(kr) ||
		v.RemovedNodes[removed].Name != "vps1" {
		t.Fatalf("removed nodes: %+v", v.RemovedNodes)
	}
	if len(v.CompromisedNodes) != 1 || v.CompromisedNodes[comp] != "vps3" {
		t.Fatalf("compromised nodes: %+v", v.CompromisedNodes)
	}
	if len(v.Nodes) != 1 || v.Nodes[live] == nil {
		t.Fatalf("live nodes: %+v", v.Nodes)
	}
	if ts, ok := DecodeNodeTombstone(mustGet(t, rep, bad)); !ok || ts.NodeKey != nil || ts.Name != "vps2" {
		t.Fatalf("tombstone with a foreign key: %+v", ts)
	}
	if _, ok := DecodeNodeTombstone(mustGet(t, rep, old)); ok {
		t.Fatal("tombstone without payload read")
	}

	// Last writer wins between a removal and a concurrent edit by another
	// admin: every replica ends with the version with the later stamp,
	// whatever the order it gets them in. The admin's own commands sync
	// first, so only truly concurrent edits race (docs/M3.md, 7.3).
	a1, a2 := state.NewReplica(rootPub), state.NewReplica(rootPub)
	edit := state.Record{Kind: KindNode, ID: live, Version: state.HLC{Wall: rep.Clock.Now().Wall + 10}}
	edit.Payload, _ = json.Marshal(Node{Name: "vps5", Address: "198.51.100.5", NodeKey: kl, Status: NodeExcluded})
	edit.Sign(rootPriv)
	tomb := state.Record{Kind: KindNode, ID: live, Version: state.HLC{Wall: edit.Version.Wall - 5}, Deleted: true}
	tomb.Payload, _ = json.Marshal(NodeTombstone{Name: "vps5", NodeKey: kl})
	tomb.Sign(rootPriv)
	a1.ApplyAll([]state.Record{edit, tomb})
	a2.ApplyAll([]state.Record{tomb})
	a2.ApplyAll([]state.Record{edit})
	for _, r := range []*state.Replica{a1, a2} {
		got, _ := r.Get(KindNode, live)
		if got.Deleted || got.Version != edit.Version {
			t.Fatalf("the later edit lost: %+v", got)
		}
	}
	// The other way round: the later removal wins.
	tomb2 := tomb
	tomb2.Version = state.HLC{Wall: edit.Version.Wall + 1}
	tomb2.Sign(rootPriv)
	a1.ApplyAll([]state.Record{tomb2})
	a2.ApplyAll([]state.Record{tomb2, edit})
	for _, r := range []*state.Replica{a1, a2} {
		v, _ := NewView(r)
		if v.Nodes[live] != nil || v.RemovedNodes[live] == nil {
			t.Fatalf("the later removal lost: %+v", v.Nodes)
		}
	}
}

func mustGet(t *testing.T, rep *state.Replica, id string) state.Record {
	t.Helper()
	r, ok := rep.Get(KindNode, id)
	if !ok {
		t.Fatal("no record", id)
	}
	return r
}
