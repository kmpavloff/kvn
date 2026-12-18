// Package admin manages the admin-side files: the admin signing key, the
// cluster SSH key, the list of known servers and a local copy of the
// signed records. Everything lives in one directory (KVN_HOME) with 0600
// files; it is the admin's equivalent of a node's replica. The private
// keys and the data files (configuration, servers, records, recovery
// state: the records hold VLESS credentials) go through secret.Stores:
// plain files for the CLI, sealed with a platform key in the app
// (docs/M2.md, section 5).
package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/crypto/ssh"

	"kvn/internal/secret"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

const (
	fileAdminKey   = "admin.key"       // Ed25519 seed, raw 32 bytes
	fileClusterSSH = "cluster_ssh"     // OpenSSH private key
	fileClusterPub = "cluster_ssh.pub" // authorized_keys line
	fileConfig     = "config.json"
	fileServers    = "servers.json"
	fileRecords    = "records.json"
	// fileRecoveryKey holds the new admin key while a root recovery is in
	// progress; it becomes admin.key when the recovery completes.
	fileRecoveryKey = "recovery.key"
	// fileRecovery is what a root recovery of several servers needs to
	// move more servers of the old cluster to the same new root later
	// (docs/M3.md, 7.6): the old cluster and a copy of its records.
	fileRecovery = "recovery.json"
	// filePairings holds the admin invites this home made that are not
	// used or expired yet (docs/ADMINS.md, 9).
	filePairings = "pairings.json"
	// fileJoin and fileJoinKey are a pending join as a second admin: what
	// the admin invite said and the new admin key, until the grant arrives
	// and the home is made (docs/ADMINS.md, 3.5).
	fileJoin    = "join.json"
	fileJoinKey = "join.key"
	// fileJoinSSH and fileJoinSSHPub are the pending join's own SSH key
	// (a co-owner, docs/ADMINS.md 4.3); they become cluster_ssh and
	// cluster_ssh.pub with the home.
	fileJoinSSH    = "join_ssh"
	fileJoinSSHPub = "join_ssh.pub"
)

// ErrNotInitialized means "kvn init" has not been run for this home.
var ErrNotInitialized = errors.New("admin: not initialized; run \"kvn init\"")

// ErrAlreadyInitialized means the home already has an admin key.
var ErrAlreadyInitialized = errors.New("already initialized")

// ErrCorrupt means a file of the home exists but cannot be read: it does
// not decrypt (damaged or changed; the storage key itself is checked when
// the app opens its storage), is not sealed where it must be, or does not
// parse. The home is never treated as empty then; the way out is a root
// recovery (the app sets the damaged home aside first).
var ErrCorrupt = errors.New("admin: a file of the admin home is damaged")

// corruptError names the damaged file and why it cannot be read; it is
// ErrCorrupt and wraps the cause. The message holds no content of the
// file.
type corruptError struct {
	name string
	err  error
}

func (e *corruptError) Error() string {
	why := "does not parse"
	switch {
	case errors.Is(e.err, secret.ErrDecrypt):
		why = "does not decrypt"
	case errors.Is(e.err, secret.ErrNotSealed):
		why = "is not encrypted"
	}
	return "admin: " + e.name + " " + why + ": it is damaged or was changed; recover control of the network (root recovery)"
}
func (e *corruptError) Is(target error) bool { return target == ErrCorrupt }
func (e *corruptError) Unwrap() error        { return e.err }

// corrupt marks read errors that mean a damaged file (not a missing one,
// not an I/O failure).
func corrupt(name string, err error) error {
	if errors.Is(err, secret.ErrDecrypt) || errors.Is(err, secret.ErrNotSealed) {
		return &corruptError{name: name, err: err}
	}
	return err
}

// DataFiles are the names of the home's data files, which go through
// Home.Data (the app migrates them from plain files once).
var DataFiles = []string{fileConfig, fileServers, fileRecords, fileRecovery, filePairings, fileJoin}

// DefaultDir returns $KVN_HOME, or <user config dir>/kvn.
func DefaultDir() (string, error) {
	if d := os.Getenv("KVN_HOME"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "kvn"), nil
}

// Home is an admin home directory.
type Home struct {
	Dir string
	// Secrets stores the private keys (admin key, cluster SSH key,
	// recovery key, pending join keys); nil means plain 0600 files.
	Secrets secret.Store
	// Data stores the data files (DataFiles: configuration, servers,
	// records, recovery state, admin invites, pending join); nil means
	// plain 0600 files.
	Data secret.Store
}

func (h *Home) secrets() secret.Store {
	if h.Secrets == nil {
		return secret.Plain{}
	}
	return h.Secrets
}

func (h *Home) data() secret.Store {
	if h.Data == nil {
		return secret.Plain{}
	}
	return h.Data
}

func (h *Home) readSecret(name string) ([]byte, error) {
	b, err := h.secrets().Read(h.path(name))
	return b, corrupt(name, err)
}

func (h *Home) writeSecret(name string, data []byte) error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	return h.secrets().Write(h.path(name), data)
}

// Config is the cluster-level admin configuration.
type Config struct {
	ClusterName string `json:"cluster_name"`
	ClusterID   string `json:"cluster_id"`
	// RootKey is the cluster root public key when the admin key is not
	// the root key (a granted admin key). Empty: the admin key is the root
	// key.
	RootKey []byte `json:"root_key,omitempty"`
}

// Server is a node the admin manages.
type Server struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	SSHPort int    `json:"ssh_port"`
	// HostKey is the pinned SSH host key in authorized_keys format.
	HostKey string `json:"host_key"`
	NodeID  string `json:"node_id"`
}

func (h *Home) path(name string) string { return filepath.Join(h.Dir, name) }

// writeFile writes atomically with mode 0600.
func (h *Home) writeFile(name string, data []byte) error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(h.Dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, h.path(name))
}

func (h *Home) readJSON(name string, v any) error {
	b, err := h.data().Read(h.path(name))
	if err != nil {
		return corrupt(name, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		// The parser's message may quote the file; it is not kept.
		return &corruptError{name: name, err: errors.New("admin: not valid JSON")}
	}
	return nil
}

func (h *Home) writeJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	return h.data().Write(h.path(name), append(b, '\n'))
}

// Check reads every file of the home that exists (keys and data) and
// returns the first error: ErrCorrupt for a damaged file. A missing file
// is no error.
func (h *Home) Check() error {
	for _, name := range []string{fileAdminKey, fileClusterSSH, fileRecoveryKey, fileJoinKey, fileJoinSSH} {
		if _, err := h.readSecret(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, name := range DataFiles {
		var v any
		if err := h.readJSON(name, &v); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Initialized reports whether an admin key exists.
func (h *Home) Initialized() bool {
	_, err := os.Stat(h.path(fileAdminKey))
	return err == nil
}

// Init creates the admin key, cluster SSH key and config. It refuses to
// overwrite an existing admin key.
func (h *Home) Init(clusterName string) (*Config, error) {
	if h.Initialized() {
		return nil, fmt.Errorf("admin: %s %w", h.Dir, ErrAlreadyInitialized)
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(h.Dir, 0o700); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	privPEM, authorized, err := sshx.GenerateKey("kvn-cluster-" + string(state.KeyIDOf(pub)))
	if err != nil {
		return nil, err
	}
	if err := h.writeSecret(fileClusterSSH, privPEM); err != nil {
		return nil, err
	}
	if err := h.writeFile(fileClusterPub, append(authorized, '\n')); err != nil {
		return nil, err
	}
	cfg := &Config{ClusterName: clusterName, ClusterID: string(state.KeyIDOf(pub))}
	if err := h.writeJSON(fileConfig, cfg); err != nil {
		return nil, err
	}
	// The admin key goes last: its presence marks a complete init.
	if err := h.writeSecret(fileAdminKey, priv.Seed()); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (h *Home) Config() (*Config, error) {
	if !h.Initialized() {
		return nil, ErrNotInitialized
	}
	var c Config
	return &c, h.readJSON(fileConfig, &c)
}

// SetClusterName changes the network's name in the configuration (the
// name the cluster settings record carries wins where there is one).
func (h *Home) SetClusterName(name string) error {
	c, err := h.Config()
	if err != nil {
		return err
	}
	if c.ClusterName == name {
		return nil
	}
	c.ClusterName = name
	return h.writeJSON(fileConfig, c)
}

// AdminKey returns the admin private key of this home: the cluster root
// key, or a granted admin key (Config.RootKey set).
func (h *Home) AdminKey() (ed25519.PrivateKey, error) {
	seed, err := h.readSecret(fileAdminKey)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInitialized
	} else if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("admin: corrupt admin key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ClusterSSH returns the cluster SSH signer and its authorized_keys line.
func (h *Home) ClusterSSH() (ssh.Signer, []byte, error) {
	pemBytes, err := h.readSecret(fileClusterSSH)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrNotInitialized
	} else if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, nil, err
	}
	line, err := os.ReadFile(h.path(fileClusterPub))
	if err != nil {
		return nil, nil, err
	}
	return signer, line, nil
}

func (h *Home) Servers() ([]Server, error) {
	var s []Server
	err := h.readJSON(fileServers, &s)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return s, err
}

// PutServer adds or replaces (by name) a server.
func (h *Home) PutServer(srv Server) error {
	list, err := h.Servers()
	if err != nil {
		return err
	}
	out := list[:0]
	for _, s := range list {
		if s.Name != srv.Name {
			out = append(out, s)
		}
	}
	out = append(out, srv)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return h.writeJSON(fileServers, out)
}

func (h *Home) RemoveServer(name string) error {
	list, err := h.Servers()
	if err != nil {
		return err
	}
	out := list[:0]
	for _, s := range list {
		if s.Name != name {
			out = append(out, s)
		}
	}
	return h.writeJSON(fileServers, out)
}

// RootKey returns the cluster root public key.
func (h *Home) RootKey() (ed25519.PublicKey, error) {
	cfg, err := h.Config()
	if err != nil {
		return nil, err
	}
	if len(cfg.RootKey) != 0 {
		if len(cfg.RootKey) != ed25519.PublicKeySize || string(state.KeyIDOf(cfg.RootKey)) != cfg.ClusterID {
			return nil, errors.New("admin: root key in config does not match the cluster id")
		}
		return cfg.RootKey, nil
	}
	priv, err := h.AdminKey()
	if err != nil {
		return nil, err
	}
	return priv.Public().(ed25519.PublicKey), nil
}

// Replica loads the local copy of the cluster records, re-verifying them.
func (h *Home) Replica() (*state.Replica, error) {
	root, err := h.RootKey()
	if err != nil {
		return nil, err
	}
	rep := state.NewReplica(root)
	var recs []state.Record
	err = h.readJSON(fileRecords, &recs)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if _, errs := rep.ApplyAll(recs); len(errs) > 0 {
		return nil, fmt.Errorf("admin: local records failed verification: %v", errs[0])
	}
	return rep, nil
}

// SaveReplica stores every record of the replica, tombstones included.
func (h *Home) SaveReplica(rep *state.Replica) error {
	recs := rep.Missing(nil)
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Kind != recs[j].Kind {
			return recs[i].Kind < recs[j].Kind
		}
		return recs[i].ID < recs[j].ID
	})
	if recs == nil {
		recs = []state.Record{}
	}
	return h.writeJSON(fileRecords, recs)
}

// Sign creates a record with a JSON payload signed by the admin key,
// versioned by the replica's clock, and applies it to the replica.
func Sign(rep *state.Replica, priv ed25519.PrivateKey, kind, id string, payload any, deleted bool) (state.Record, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return state.Record{}, err
		}
	}
	return SignRaw(rep, priv, kind, id, body, deleted)
}

// SignRaw is Sign with a payload used as is (admin records).
func SignRaw(rep *state.Replica, priv ed25519.PrivateKey, kind, id string, body []byte, deleted bool) (state.Record, error) {
	rec := state.Record{Kind: kind, ID: id, Version: rep.Clock.Now(), Deleted: deleted, Payload: body}
	rec.Sign(priv)
	if _, err := rep.Apply(rec); err != nil {
		return state.Record{}, err
	}
	return rec, nil
}

// PrepareRecovery returns the keys of a home being made by root recovery
// (docs/ARCHITECTURE.md, 5.5): a new root key (a new cluster identity) and
// a new cluster SSH key. They are written before the server is contacted,
// so an interrupted recovery reuses them instead of leaving keys on the
// server that nobody has. The home counts as initialized only after
// CompleteRecovery.
func (h *Home) PrepareRecovery() (ed25519.PrivateKey, ssh.Signer, []byte, error) {
	if h.Initialized() {
		return nil, nil, nil, fmt.Errorf("admin: %s is %w; recover into a new home", h.Dir, ErrAlreadyInitialized)
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	if err := os.Chmod(h.Dir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	var priv ed25519.PrivateKey
	switch seed, err := h.readSecret(fileRecoveryKey); {
	case err == nil && len(seed) == ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(seed)
	case err == nil:
		return nil, nil, nil, errors.New("admin: corrupt " + fileRecoveryKey)
	case errors.Is(err, os.ErrNotExist):
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, nil, nil, err
		}
		// A new admin key needs a new SSH key too.
		os.Remove(h.path(fileClusterSSH))
		if err := h.writeSecret(fileRecoveryKey, priv.Seed()); err != nil {
			return nil, nil, nil, err
		}
	default:
		return nil, nil, nil, err
	}
	if _, err := os.Stat(h.path(fileClusterSSH)); errors.Is(err, os.ErrNotExist) {
		id := state.KeyIDOf(priv.Public().(ed25519.PublicKey))
		privPEM, authorized, err := sshx.GenerateKey("kvn-cluster-" + string(id))
		if err != nil {
			return nil, nil, nil, err
		}
		if err := h.writeFile(fileClusterPub, append(authorized, '\n')); err != nil {
			return nil, nil, nil, err
		}
		if err := h.writeSecret(fileClusterSSH, privPEM); err != nil {
			return nil, nil, nil, err
		}
	}
	signer, line, err := h.ClusterSSH()
	if err != nil {
		return nil, nil, nil, err
	}
	return priv, signer, line, nil
}

// RecoveryState reads the state of a root recovery (fileRecovery) into v;
// os.ErrNotExist if there is none.
func (h *Home) RecoveryState(v any) error { return h.readJSON(fileRecovery, v) }

// SaveRecoveryState writes the state of a root recovery.
func (h *Home) SaveRecoveryState(v any) error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	return h.writeJSON(fileRecovery, v)
}

// CompleteRecovery writes the configuration, servers and records of a
// recovered home and then makes the recovery key its admin key, which is
// the root key of cfg.ClusterID.
func (h *Home) CompleteRecovery(cfg Config, servers []Server, rep *state.Replica) error {
	seed, err := h.readSecret(fileRecoveryKey)
	if err != nil {
		return err
	}
	if len(seed) != ed25519.SeedSize || string(state.KeyIDOf(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))) != cfg.ClusterID ||
		rep.ClusterID() != cfg.ClusterID {
		return errors.New("admin: the recovery key is not the root key of the recovered cluster")
	}
	cfg.RootKey = nil
	if err := h.writeJSON(fileConfig, cfg); err != nil {
		return err
	}
	if err := h.writeJSON(fileServers, servers); err != nil {
		return err
	}
	if err := h.SaveReplica(rep); err != nil {
		return err
	}
	if h.Secrets == nil {
		return os.Rename(h.path(fileRecoveryKey), h.path(fileAdminKey))
	}
	// A sealed file is bound to its name: re-seal it under the new one.
	if err := h.writeSecret(fileAdminKey, seed); err != nil {
		return err
	}
	return os.Remove(h.path(fileRecoveryKey))
}

// HasClusterSSH reports whether the home has an SSH key to log in to
// servers (a home made by joining as a second admin has none).
func (h *Home) HasClusterSSH() bool {
	_, err := os.Stat(h.path(fileClusterSSH))
	return err == nil
}

// Pairings reads the admin invites this home made into v; os.ErrNotExist
// if there are none.
func (h *Home) Pairings(v any) error { return h.readJSON(filePairings, v) }

// SavePairings writes the admin invites this home made.
func (h *Home) SavePairings(v any) error { return h.writeJSON(filePairings, v) }

// JoinPending reports whether a join as a second admin is pending.
func (h *Home) JoinPending() bool {
	_, err := os.Stat(h.path(fileJoin))
	return err == nil
}

// JoinState reads a pending join into v; os.ErrNotExist if there is none.
func (h *Home) JoinState(v any) error { return h.readJSON(fileJoin, v) }

// StartJoin begins a join as a second admin: a new admin key (join.key)
// and the join's state (join.json, v); with withSSH also the device's own
// SSH key (join_ssh, commented "kvn-admin-<admin key ID>"). The home must
// not be initialized; it counts as initialized only after CompleteJoin, so
// an interrupted join never leaves an admin without data.
func (h *Home) StartJoin(v any, withSSH bool) (ed25519.PrivateKey, error) {
	if h.Initialized() {
		return nil, fmt.Errorf("admin: %s %w", h.Dir, ErrAlreadyInitialized)
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(h.Dir, 0o700); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{fileJoinSSH, fileJoinSSHPub} {
		if err := os.Remove(h.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if withSSH {
		privPEM, authorized, err := sshx.GenerateKey(AdminSSHComment(string(state.KeyIDOf(pub))))
		if err != nil {
			return nil, err
		}
		if err := h.writeFile(fileJoinSSHPub, append(authorized, '\n')); err != nil {
			return nil, err
		}
		if err := h.writeSecret(fileJoinSSH, privPEM); err != nil {
			return nil, err
		}
	}
	if err := h.writeSecret(fileJoinKey, priv.Seed()); err != nil {
		return nil, err
	}
	if err := h.writeJSON(fileJoin, v); err != nil {
		h.CancelJoin()
		return nil, err
	}
	return priv, nil
}

// AdminSSHComment is the comment of the own SSH key of the admin key id
// (a second admin device) in root's authorized_keys on the servers.
func AdminSSHComment(id string) string { return "kvn-admin-" + id }

// ClusterSSHComment is the comment of the cluster SSH key of the home with
// root key id.
func ClusterSSHComment(id string) string { return "kvn-cluster-" + id }

// JoinSSH returns the authorized_keys line of the pending join's own SSH
// key, or nil if it has none.
func (h *Home) JoinSSH() ([]byte, error) {
	line, err := os.ReadFile(h.path(fileJoinSSHPub))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return line, err
}

// JoinKey returns the admin key of a pending join.
func (h *Home) JoinKey() (ed25519.PrivateKey, error) {
	seed, err := h.readSecret(fileJoinKey)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("admin: corrupt " + fileJoinKey)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// CancelJoin forgets a pending join and its keys.
func (h *Home) CancelJoin() error {
	for _, name := range []string{fileJoin, fileJoinKey, fileJoinSSH, fileJoinSSHPub} {
		if err := os.Remove(h.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// CompleteJoin makes the home of a granted admin key: the configuration
// (with the root key), an empty server list, the records, the pending
// join's SSH key (if any) as the home's SSH key, and then the pending join
// key becomes the admin key (last: it marks a complete home). The pending
// join is forgotten.
func (h *Home) CompleteJoin(cfg Config, rep *state.Replica) error {
	if h.Initialized() {
		return fmt.Errorf("admin: %s %w", h.Dir, ErrAlreadyInitialized)
	}
	priv, err := h.JoinKey()
	if err != nil {
		return err
	}
	if len(cfg.RootKey) != ed25519.PublicKeySize || string(state.KeyIDOf(cfg.RootKey)) != cfg.ClusterID || rep.ClusterID() != cfg.ClusterID ||
		string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) == cfg.ClusterID {
		return errors.New("admin: the join key is not an admin key of the joined cluster")
	}
	if err := h.writeJSON(fileConfig, cfg); err != nil {
		return err
	}
	if err := h.writeJSON(fileServers, []Server{}); err != nil {
		return err
	}
	if err := h.SaveReplica(rep); err != nil {
		return err
	}
	if line, err := h.JoinSSH(); err != nil {
		return err
	} else if line != nil {
		pemBytes, err := h.readSecret(fileJoinSSH)
		if err != nil {
			return err
		}
		if err := h.writeFile(fileClusterPub, line); err != nil {
			return err
		}
		if err := h.writeSecret(fileClusterSSH, pemBytes); err != nil {
			return err
		}
	}
	if h.Secrets == nil {
		if err := os.Rename(h.path(fileJoinKey), h.path(fileAdminKey)); err != nil {
			return err
		}
	} else {
		// A sealed file is bound to its name: re-seal it under the new one.
		if err := h.writeSecret(fileAdminKey, priv.Seed()); err != nil {
			return err
		}
	}
	return h.CancelJoin()
}
