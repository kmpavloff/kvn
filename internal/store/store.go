// Package store persists a node's state in SQLite: the replica's records,
// the traffic counters, the xray stats baselines and local secrets.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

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
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			db.Close()
			return nil, err
		}
	}
	return &Store{db: db}, nil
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

// SaveRecords upserts records (normally the replica's current version of
// each key).
func (s *Store) SaveRecords(recs []state.Record) error {
	if len(recs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
	return tx.Commit()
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
