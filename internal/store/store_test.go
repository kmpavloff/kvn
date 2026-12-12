package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"kvn/internal/state"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "kvn.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("db mode: %v %v", fi.Mode(), err)
	}
	if _, err := s.Meta("x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing meta: %v", err)
	}
	if err := s.SetMeta("x", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("x", []byte("2")); err != nil {
		t.Fatal(err)
	}

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	r1 := state.Record{Kind: "client", ID: "c-1", Version: state.HLC{Wall: 1}, Payload: []byte(`{"a":1}`)}
	r1.Sign(priv)
	r2 := state.Record{Kind: "client", ID: "c-1", Version: state.HLC{Wall: 2}, Payload: []byte(`{"a":2}`)}
	r2.Sign(priv)
	tomb := state.Record{Kind: "device", ID: "d-1", Version: state.HLC{Wall: 3}, Deleted: true}
	tomb.Sign(priv)
	if err := s.SaveRecords([]state.Record{r1, tomb}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRecords([]state.Record{r2}); err != nil {
		t.Fatal(err)
	}

	k := state.UsageKey{Node: "n", Device: "d-1", Period: "2026-12"}
	big := state.Usage{Up: 1 << 62, Down: 5}
	if err := s.SavePoll(map[state.UsageKey]state.Usage{k: big},
		map[string]Baseline{"d-1": {Up: 10, Down: 20}}, map[string][]byte{"xray_start": []byte("123")}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePoll(nil, map[string]Baseline{"d-2": {Up: 1}}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, _ := s.Meta("x"); string(v) != "2" {
		t.Fatalf("meta = %q", v)
	}
	recs, err := s.LoadRecords()
	if err != nil || len(recs) != 2 {
		t.Fatalf("records: %v %d", err, len(recs))
	}
	for _, r := range recs {
		if r.Kind == "client" && (string(r.Payload) != `{"a":2}` || !r.Verify(priv.Public().(ed25519.PublicKey))) {
			t.Fatalf("client record not byte-exact: %+v", r)
		}
		if r.Kind == "device" && !r.Deleted {
			t.Fatal("tombstone lost")
		}
	}
	u, err := s.LoadUsage()
	if err != nil || u[k] != big {
		t.Fatalf("usage: %v %+v", err, u)
	}
	b, err := s.LoadBaselines()
	if err != nil || len(b) != 1 || b["d-2"].Up != 1 {
		t.Fatalf("baselines replaced wholesale: %v %+v", err, b)
	}
	if v, _ := s.Meta("xray_start"); string(v) != "123" {
		t.Fatalf("poll meta = %q", v)
	}
}
