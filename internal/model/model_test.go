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
