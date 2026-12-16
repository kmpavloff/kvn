// Package store persists a node's state in SQLite: the replica's records,
// the traffic counters, the xray stats baselines, the latest node reports,
// the enrollment observations and local secrets.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
const schemaVersion = 4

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
	`CREATE TABLE IF NOT EXISTS node_reports (
		node_id TEXT PRIMARY KEY,
		seq     INTEGER NOT NULL,
		payload BLOB NOT NULL,
		sig     BLOB NOT NULL
	);`,
	// 3 -> 4 (M3.3): node-signed enrollment observations, this node's and
	// its neighbours' (docs/M3.md, 5.2-5.4). The rows of enrollments become
	// this node's observations when the agent first opens the database
	// (they need its key: ConvertEnrollments); replaced_keys stays as a
	// local supplement.
	`CREATE TABLE IF NOT EXISTS enroll_obs (
		id             TEXT PRIMARY KEY,
		node_id        TEXT NOT NULL,
		device_id      TEXT NOT NULL,
		device_key     BLOB NOT NULL,
		token_hash     BLOB NOT NULL,
		invite_expires INTEGER NOT NULL,
		enrolled_at    INTEGER NOT NULL,
		sig            BLOB NOT NULL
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

// DropNode deletes what this node holds of another node: its counters and
// its report, in one transaction (a node removed as compromised, docs/M3.md
// 7.3). Its enrollment observations go through SaveEnrollObs.
func (s *Store) DropNode(node string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM usage WHERE node = ?`, node); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM node_reports WHERE node_id = ?`, node); err != nil {
		return err
	}
	return tx.Commit()
}

// Enrollment is a row of the M2 enrollments table: an app enrolled as a
// device with an invite (this node's observation before M3.3). Since
// schema 4 the agent converts the rows into signed observations on start
// (ConvertEnrollments) and writes no new ones.
type Enrollment struct {
	DeviceID   string
	DeviceKey  []byte
	TokenHash  []byte
	EnrolledAt time.Time
}

// AddEnrollment stores an M2 enrollment row (tests of the conversion).
func (s *Store) AddEnrollment(e Enrollment) error {
	_, err := s.db.Exec(`INSERT INTO enrollments (device_id, device_key, token_hash, enrolled_at) VALUES (?, ?, ?, ?)`,
		e.DeviceID, e.DeviceKey, e.TokenHash, e.EnrolledAt.UnixMilli())
	return err
}

// AddReplacedKey stores an M2 replaced key row (tests).
func (s *Store) AddReplacedKey(deviceID string, key []byte, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO replaced_keys (device_id, device_key, replaced_at) VALUES (?, ?, ?)
		ON CONFLICT (device_id, device_key) DO UPDATE SET replaced_at = excluded.replaced_at`, deviceID, key, at.UnixMilli())
	return err
}

// ReplacedKeys returns the replaced device keys of every device, newest
// first: keys of earlier installations an M2 agent replaced after a reset
// (docs/M2.md, 3.3), a local supplement to the superseded keys computed
// from the observations (docs/M3.md, 5.4).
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

// LoadEnrollments returns the M2 enrollment rows not converted yet.
func (s *Store) LoadEnrollments() ([]Enrollment, error) {
	rows, err := s.db.Query(`SELECT device_id, device_key, token_hash, enrolled_at FROM enrollments ORDER BY device_id`)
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

// ConvertEnrollments stores obs (this node's observations made from the
// M2 enrollment rows) and deletes those rows, in one transaction.
func (s *Store) ConvertEnrollments(obs []state.EnrollObs) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := putObs(tx, obs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM enrollments`); err != nil {
		return err
	}
	return tx.Commit()
}

func putObs(tx *sql.Tx, obs []state.EnrollObs) error {
	for _, o := range obs {
		if _, err := tx.Exec(`INSERT INTO enroll_obs (id, node_id, device_id, device_key, token_hash, invite_expires, enrolled_at, sig)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET sig = excluded.sig`,
			o.ID(), o.NodeID, o.DeviceID, o.DeviceKey, o.TokenHash, o.InviteExpires, o.EnrolledAt, o.Sig); err != nil {
			return err
		}
	}
	return nil
}

// LoadEnrollObs returns every stored enrollment observation, sorted by ID.
// The caller re-verifies them.
func (s *Store) LoadEnrollObs() ([]state.EnrollObs, error) {
	rows, err := s.db.Query(`SELECT node_id, device_id, device_key, token_hash, invite_expires, enrolled_at, sig
		FROM enroll_obs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []state.EnrollObs
	for rows.Next() {
		var o state.EnrollObs
		if err := rows.Scan(&o.NodeID, &o.DeviceID, &o.DeviceKey, &o.TokenHash, &o.InviteExpires, &o.EnrolledAt, &o.Sig); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SaveEnrollObs stores add and deletes the observations with the IDs in
// del, in one transaction.
func (s *Store) SaveEnrollObs(add []state.EnrollObs, del []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range del {
		if _, err := tx.Exec(`DELETE FROM enroll_obs WHERE id = ?`, id); err != nil {
			return err
		}
	}
	if err := putObs(tx, add); err != nil {
		return err
	}
	return tx.Commit()
}
