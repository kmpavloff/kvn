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
