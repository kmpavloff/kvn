// Package store persists a node's state in SQLite: the replica's records,
// the traffic counters, the xray stats baselines, the latest node reports
// and local secrets.
package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kvn/internal/state"

	_ "modernc.org/sqlite" // pure Go driver, keeps the agent cgo-free
)

const schema = `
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

// schemaVersion is stored in PRAGMA user_version. Version 0 is the M1
// schema above; each migration below brings the database one version up.
const schemaVersion = 3

var migrations = []string{
	// 0 -> 1 (M2): devices enrolled through an invite. A node's
	// observation, not a replicated record (docs/M2.md, 3.1 and 3.6).
	`CREATE TABLE IF NOT EXISTS enrollments (
		device_id   TEXT PRIMARY KEY,
		device_key  BLOB NOT NULL,
		token_hash  BLOB NOT NULL,
		enrolled_at INTEGER NOT NULL
	);`,
	// 1 -> 2: device keys replaced by a re-enrollment after the admin
	// reset the device (a new invite for an enrolled device), so the old
	// installation learns why it lost access (docs/M2.md, 3.3).
	`CREATE TABLE IF NOT EXISTS replaced_keys (
		device_id   TEXT NOT NULL,
		device_key  BLOB NOT NULL,
		replaced_at INTEGER NOT NULL,
		PRIMARY KEY (device_id, device_key)
	);`,
	// 2 -> 3 (M3.2): the latest signed report of every node, this node's
	// own included (docs/M3.md, 4.2); the counters they carry go to usage.
	// M3.3 adds enrollment observations as the next version.
	`CREATE TABLE IF NOT EXISTS node_reports (
		node_id TEXT PRIMARY KEY,
		seq     INTEGER NOT NULL,
		payload BLOB NOT NULL,
		sig     BLOB NOT NULL
	);`,
}

// ErrNotFound is returned by Meta for a missing key.
var ErrNotFound = errors.New("store: not found")

type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the database at path. The parent
// directory is created with mode 0700 and the file is restricted to 0600.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: init schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			db.Close()
			return nil, err
		}
	}
	return &Store{db: db}, nil
}

func migrate(db *sql.DB) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return fmt.Errorf("store: schema version: %w", err)
	}
	if v > schemaVersion {
		return fmt.Errorf("store: database schema %d is newer than this agent supports (%d)", v, schemaVersion)
	}
	for ; v < schemaVersion; v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migrate to schema %d: %w", v+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Meta(key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *Store) SetMeta(key string, value []byte) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ReplaceRecords makes recs (normally all of the replica's records) the
// stored records and sets the given meta values, in one transaction.
// Records the replica dropped (e.g. those of a revoked admin) are deleted.
func (s *Store) ReplaceRecords(recs []state.Record, meta map[string][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM records`); err != nil {
		return err
	}
	for _, r := range recs {
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO records (kind, id, data) VALUES (?, ?, ?)
			ON CONFLICT (kind, id) DO UPDATE SET data = excluded.data`, r.Kind, r.ID, data); err != nil {
			return err
		}
	}
	for k, v := range meta {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Backup writes a consistent copy of the database to path (which must not
// exist), mode 0600.
func (s *Store) Backup(path string) error {
	if _, err := s.db.Exec(`VACUUM INTO ?`, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// LoadRecords returns every stored record. The caller re-verifies them by
// applying them to a fresh replica.
func (s *Store) LoadRecords() ([]state.Record, error) {
	rows, err := s.db.Query(`SELECT data FROM records`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []state.Record
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var r state.Record
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Baseline is the last seen cumulative xray counter of one user.
type Baseline struct {
	Up   uint64
	Down uint64
}

// LoadUsage returns all stored counters.
func (s *Store) LoadUsage() (map[state.UsageKey]state.Usage, error) {
	rows, err := s.db.Query(`SELECT node, device, period, up, down FROM usage`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[state.UsageKey]state.Usage{}
	for rows.Next() {
		var k state.UsageKey
		var u state.Usage
		var up, down int64
		if err := rows.Scan(&k.Node, &k.Device, &k.Period, &up, &down); err != nil {
			return nil, err
		}
		u.Up, u.Down = uint64(up), uint64(down)
		out[k] = u
	}
	return out, rows.Err()
}

// LoadBaselines returns the per-user xray counter baselines.
func (s *Store) LoadBaselines() (map[string]Baseline, error) {
	rows, err := s.db.Query(`SELECT email, up, down FROM baselines`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Baseline{}
	for rows.Next() {
		var email string
		var up, down int64
		if err := rows.Scan(&email, &up, &down); err != nil {
			return nil, err
		}
		out[email] = Baseline{uint64(up), uint64(down)}
	}
	return out, rows.Err()
}

// SavePoll atomically stores updated counters, the full set of baselines
// and extra meta values. Writing counters and baselines in one
// transaction is what prevents double counting after an agent crash.
func (s *Store) SavePoll(usage map[state.UsageKey]state.Usage, baselines map[string]Baseline, meta map[string][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, u := range usage {
		if _, err := tx.Exec(`INSERT INTO usage (node, device, period, up, down) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (node, device, period) DO UPDATE SET up = excluded.up, down = excluded.down`,
			k.Node, k.Device, k.Period, int64(u.Up), int64(u.Down)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM baselines`); err != nil {
		return err
	}
	for email, b := range baselines {
		if _, err := tx.Exec(`INSERT INTO baselines (email, up, down) VALUES (?, ?, ?)`,
			email, int64(b.Up), int64(b.Down)); err != nil {
			return err
		}
	}
	for k, v := range meta {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadReports returns every stored node report. The caller re-verifies
// them before passing them on.
func (s *Store) LoadReports() ([]state.NodeReport, error) {
	rows, err := s.db.Query(`SELECT node_id, seq, payload, sig FROM node_reports ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []state.NodeReport
	for rows.Next() {
		var r state.NodeReport
		if err := rows.Scan(&r.NodeID, &r.Seq, &r.Payload, &r.Sig); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveReports stores node reports (each replacing its node's stored one)
// and updated counters, in one transaction.
func (s *Store) SaveReports(reports []state.NodeReport, usage map[state.UsageKey]state.Usage) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range reports {
		if _, err := tx.Exec(`INSERT INTO node_reports (node_id, seq, payload, sig) VALUES (?, ?, ?, ?)
			ON CONFLICT (node_id) DO UPDATE SET seq = excluded.seq, payload = excluded.payload, sig = excluded.sig`,
			r.NodeID, r.Seq, r.Payload, r.Sig); err != nil {
			return err
		}
	}
	for k, u := range usage {
		if _, err := tx.Exec(`INSERT INTO usage (node, device, period, up, down) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (node, device, period) DO UPDATE SET up = excluded.up, down = excluded.down`,
			k.Node, k.Device, k.Period, int64(u.Up), int64(u.Down)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Enrollment records that an app enrolled as a device with an invite: the
// device's public key and the hash of the token it used.
type Enrollment struct {
	DeviceID   string
	DeviceKey  []byte
	TokenHash  []byte
	EnrolledAt time.Time
}

// ErrExists is returned by AddEnrollment for a device that is already
// enrolled.
var ErrExists = errors.New("store: already exists")

// AddEnrollment stores an enrollment; a device enrolls at most once.
func (s *Store) AddEnrollment(e Enrollment) error {
	_, err := s.db.Exec(`INSERT INTO enrollments (device_id, device_key, token_hash, enrolled_at) VALUES (?, ?, ?, ?)`,
		e.DeviceID, e.DeviceKey, e.TokenHash, e.EnrolledAt.UnixMilli())
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrExists
	}
	return err
}

// ReplaceEnrollment replaces a device's enrollment prev with next (the
// device was reset and enrolled again with its new invite) and remembers
// prev's key as replaced, keeping the newest keep replaced keys of the
// device. It fails with ErrExists if the stored enrollment is no longer
// prev.
func (s *Store) ReplaceEnrollment(prev, next Enrollment, keep int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE enrollments SET device_key = ?, token_hash = ?, enrolled_at = ?
		WHERE device_id = ? AND device_key = ? AND token_hash = ?`,
		next.DeviceKey, next.TokenHash, next.EnrolledAt.UnixMilli(), prev.DeviceID, prev.DeviceKey, prev.TokenHash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 || next.DeviceID != prev.DeviceID {
		return ErrExists
	}
	if _, err := tx.Exec(`DELETE FROM replaced_keys WHERE device_id = ? AND device_key = ?`, next.DeviceID, next.DeviceKey); err != nil {
		return err
	}
	if !bytes.Equal(prev.DeviceKey, next.DeviceKey) {
		if _, err := tx.Exec(`INSERT INTO replaced_keys (device_id, device_key, replaced_at) VALUES (?, ?, ?)
			ON CONFLICT (device_id, device_key) DO UPDATE SET replaced_at = excluded.replaced_at`,
			prev.DeviceID, prev.DeviceKey, next.EnrolledAt.UnixMilli()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM replaced_keys WHERE device_id = ? AND device_key NOT IN
		(SELECT device_key FROM replaced_keys WHERE device_id = ? ORDER BY replaced_at DESC, device_key LIMIT ?)`,
		next.DeviceID, next.DeviceID, keep); err != nil {
		return err
	}
	return tx.Commit()
}

// ReplacedKeys returns the replaced device keys of every device, newest
// first.
func (s *Store) ReplacedKeys() (map[string][][]byte, error) {
	rows, err := s.db.Query(`SELECT device_id, device_key FROM replaced_keys ORDER BY device_id, replaced_at DESC, device_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][][]byte{}
	for rows.Next() {
		var id string
		var key []byte
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		out[id] = append(out[id], key)
	}
	return out, rows.Err()
}

// LoadEnrollments returns every enrollment.
func (s *Store) LoadEnrollments() ([]Enrollment, error) {
	rows, err := s.db.Query(`SELECT device_id, device_key, token_hash, enrolled_at FROM enrollments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Enrollment
	for rows.Next() {
		var e Enrollment
		var ms int64
		if err := rows.Scan(&e.DeviceID, &e.DeviceKey, &e.TokenHash, &ms); err != nil {
			return nil, err
		}
		e.EnrolledAt = time.UnixMilli(ms).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}
