package model

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"testing"

	"kvn/internal/state"
)

func TestReroot(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	gonePub, _, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(rootPub)
	sign := func(priv ed25519.PrivateKey, kind, id string, payload []byte, deleted bool) {
		t.Helper()
		r := state.Record{Kind: kind, ID: id, Version: rep.Clock.Now(), Payload: payload, Deleted: deleted}
		r.Sign(priv)
		if _, err := rep.Apply(r); err != nil {
			t.Fatal(err)
		}
	}
	old := rep.ClusterID()
	sign(rootPriv, state.KindAdmin, string(state.KeyIDOf(adminPub)), adminPub, false)
	sign(rootPriv, state.KindAdmin, string(state.KeyIDOf(gonePub)), gonePub, true)
	sign(rootPriv, KindCluster, old, []byte(`{"name":"fam"}`), false)
	sign(rootPriv, KindCluster, "stale", []byte(`{"name":"x"}`), false)
	sign(adminPriv, KindClient, "c-1", []byte(`{"name":"a","status":"active"}`), false)
	sign(rootPriv, KindDevice, "d-1", []byte(`{"client_id":"c-1"}`), true)
	// Node and device tombstones are carried over with their content
	// (docs/M3.md, 7.6); others are not.
	sign(rootPriv, KindNode, "n-gone", []byte(`{"name":"vps9"}`), true)
	sign(rootPriv, KindPolicy, "p-old", nil, true)
	// The peering credential is not carried over: the new home issues one.
	sign(rootPriv, KindPeering, old, []byte(`{"vless_uuid":"11111111-1111-4111-8111-111111111111"}`), false)
	// Nor are the admin keys' descriptions: their grants stay behind.
	sign(rootPriv, KindAdminInfo, string(state.KeyIDOf(adminPub)), []byte(`{"name":"Mac"}`), false)
	sign(rootPriv, KindAdminInfo, old, []byte(`{"name":"phone"}`), false)
	// Nor how to log in to the nodes: the recovery writes it for the nodes
	// it moves.
	sign(adminPriv, KindServerSSH, "n-1", []byte(`{"host":"203.0.113.5","port":22,"host_key":"ssh-ed25519 AAAA"}`), false)
	sign(rootPriv, KindServerSSH, "n-gone", nil, true)
	// The network's routing rules move to the new cluster ID, as the
	// cluster settings do (docs/M5.md, 4.2).
	sign(adminPriv, KindRouting, old, []byte(`{"mode":"except","lists":[]}`), false)
	sign(rootPriv, KindRouting, "stale", []byte(`{"lists":[]}`), false)

	if got := Admins(rep); len(got) != 3 || !got[0].Root || got[0].ID != old {
		t.Fatalf("admins = %+v", got)
	}
	carry, dropped := Reroot(rep.Records(), old, "newid")
	if !slices.Equal(dropped, []string{string(state.KeyIDOf(adminPub))}) {
		t.Fatalf("dropped = %v", dropped)
	}
	if len(carry) != 5 {
		t.Fatalf("carry = %+v", carry)
	}
	for _, r := range carry {
		if r.Author != "" || r.Sig != nil || r.Version != (state.HLC{}) {
			t.Fatalf("not a template: %+v", r)
		}
		switch r.Kind {
		case KindCluster:
			if r.ID != "newid" || string(r.Payload) != `{"name":"fam"}` {
				t.Fatalf("cluster record = %+v", r)
			}
		case KindRouting:
			if r.ID != "newid" || r.Deleted || string(r.Payload) != `{"mode":"except","lists":[]}` {
				t.Fatalf("routing record = %+v", r)
			}
		case KindClient:
			if r.ID != "c-1" || r.Deleted {
				t.Fatalf("client record = %+v", r)
			}
		case KindDevice:
			if r.ID != "d-1" || !r.Deleted || string(r.Payload) != `{"client_id":"c-1"}` {
				t.Fatalf("device tombstone = %+v", r)
			}
		case KindNode:
			if r.ID != "n-gone" || !r.Deleted || string(r.Payload) != `{"name":"vps9"}` {
				t.Fatalf("node tombstone = %+v", r)
			}
		default:
			t.Fatalf("unexpected %s/%s", r.Kind, r.ID)
		}
	}
}
