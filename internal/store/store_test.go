package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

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

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	r1 := state.Record{Kind: "client", ID: "c-1", Version: state.HLC{Wall: 1}, Payload: []byte(`{"a":1}`)}
	r1.Sign(priv)
	r2 := state.Record{Kind: "client", ID: "c-1", Version: state.HLC{Wall: 2}, Payload: []byte(`{"a":2}`)}
	r2.Sign(priv)
	tomb := state.Record{Kind: "device", ID: "d-1", Version: state.HLC{Wall: 3}, Deleted: true}
	tomb.Sign(priv)
	if err := s.ReplaceRecords([]state.Record{r1, tomb}, nil); err != nil {
		t.Fatal(err)
	}
	// The replica replaced r1 and set a meta value in the same transaction.
	if err := s.ReplaceRecords([]state.Record{r2, tomb}, map[string][]byte{"x": []byte("2")}); err != nil {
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

// Backup writes a consistent, private copy that opens as a store.
func TestBackup(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetMeta("root_key", []byte("old")); err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(dir, "kvn.db.bak")
	if err := s.Backup(bak); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("root_key", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(bak); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode: %v %v", fi, err)
	}
	if err := s.Backup(bak); err == nil {
		t.Fatal("backup overwrote an existing file")
	}
	b, err := Open(bak)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if v, _ := b.Meta("root_key"); string(v) != "old" {
		t.Fatalf("backup meta = %q", v)
	}
}

// An M1 database (schema version 0, no enrollments table) is migrated in
// place on open, through every schema up to the current one; its data
// stays.
func TestMigrateFromM1Schema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kvn.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// The M1 schema, verbatim, and some data.
	if _, err := db.Exec(m1Schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('root_key', x'01');
		INSERT INTO usage (node, device, period, up, down) VALUES ('n', 'd-1', '2026-12', 5, 7);`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Meta("root_key"); string(v) != "\x01" {
		t.Fatalf("meta lost: %q", v)
	}
	u, err := s.LoadUsage()
	if err != nil || u[state.UsageKey{Node: "n", Device: "d-1", Period: "2026-12"}] != (state.Usage{Up: 5, Down: 7}) {
		t.Fatalf("usage lost: %v %v", u, err)
	}
	var ver int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != schemaVersion {
		t.Fatalf("user_version = %d, %v", ver, err)
	}
	now := time.UnixMilli(time.Now().UnixMilli()).UTC()
	e := Enrollment{DeviceID: "d-1", DeviceKey: []byte("k"), TokenHash: []byte("h"), EnrolledAt: now}
	if err := s.AddEnrollment(e); err != nil {
		t.Fatal(err)
	}
	if err := s.AddReplacedKey("d-1", []byte("k0"), now); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Reopening is a no-op; the M2 rows persist until converted.
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadEnrollments()
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], e) {
		t.Fatalf("enrollments: %+v %v", got, err)
	}
	// Schema 4: the rows become observations in one transaction; the
	// replaced keys stay.
	o := state.EnrollObs{NodeID: "0123456789abcdef", DeviceID: "d-1", DeviceKey: []byte("k"), TokenHash: []byte("h"),
		InviteExpires: 7, EnrolledAt: now.UnixMilli(), Sig: []byte("s")}
	if err := s.ConvertEnrollments([]state.EnrollObs{o}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.LoadEnrollments(); len(got) != 0 {
		t.Fatalf("converted rows left: %+v", got)
	}
	obs, err := s.LoadEnrollObs()
	if err != nil || len(obs) != 1 || !reflect.DeepEqual(obs[0], o) {
		t.Fatalf("observations: %+v %v", obs, err)
	}
	if rk, err := s.ReplacedKeys(); err != nil || len(rk["d-1"]) != 1 || string(rk["d-1"][0]) != "k0" {
		t.Fatalf("replaced keys: %q %v", rk, err)
	}
	o2 := o
	o2.EnrolledAt++
	if err := s.SaveEnrollObs([]state.EnrollObs{o2}, []string{o.ID()}); err != nil {
		t.Fatal(err)
	}
	if obs, _ := s.LoadEnrollObs(); len(obs) != 1 || obs[0].EnrolledAt != o2.EnrolledAt {
		t.Fatalf("after save: %+v", obs)
	}
	// Node reports (schema 3): one per node, replaced, stored with the
	// counters they brought in one transaction.
	r1 := state.NodeReport{NodeID: "0123456789abcdef", Seq: 5, Payload: []byte(`{}`), Sig: []byte("s1")}
	r2 := state.NodeReport{NodeID: "0123456789abcdef", Seq: 6, Payload: []byte(`{"a":1}`), Sig: []byte("s2")}
	k := state.UsageKey{Node: "0123456789abcdef", Device: "d-1", Period: "2026-12"}
	if err := s.SaveReports([]state.NodeReport{r1}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReports([]state.NodeReport{r2}, map[state.UsageKey]state.Usage{k: {Up: 3, Down: 4}}); err != nil {
		t.Fatal(err)
	}
	reps, err := s.LoadReports()
	if err != nil || len(reps) != 1 || !reflect.DeepEqual(reps[0], r2) {
		t.Fatalf("reports: %+v %v", reps, err)
	}
	if u, _ := s.LoadUsage(); u[k] != (state.Usage{Up: 3, Down: 4}) {
		t.Fatalf("usage from a report: %v", u)
	}
	// A database from a newer agent is refused, not silently used.
	if _, err := s.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("newer schema accepted")
	}
}

const m1Schema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
	kind TEXT NOT NULL,
	id   TEXT NOT NULL,
	data BLOB NOT NULL,
	PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS usage (
	node   TEXT NOT NULL,
	device TEXT NOT NULL,
	period TEXT NOT NULL,
	up     INTEGER NOT NULL,
	down   INTEGER NOT NULL,
	PRIMARY KEY (node, device, period)
);
CREATE TABLE IF NOT EXISTS baselines (
	email TEXT PRIMARY KEY,
	up    INTEGER NOT NULL,
	down  INTEGER NOT NULL
);
`
