package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"kvn/core/profile"
	"kvn/internal/clientapi"
	"kvn/internal/secret"
	"kvn/internal/state"
)

// Several accesses (issue #17): an app keeps every access it accepted —
// one network each, with its own device key, state and pinned server —
// and one of them is active: the VPN, the profile shown and the refreshes
// of the link monitor use it.
//
// On disk (dir is the app's client directory):
//
//	dir/accesses.json      the index: order, the active access, a pending one
//	dir/<id>/state.json    each access as a Client directory
//	dir/<id>/device.key
//
// The index holds no secrets (IDs and times); it goes through the same
// store as the state files (the app seals it). The access directories
// are the truth about what an access holds; the index only says which
// directories are accesses, in which order, and which is active.

// IndexFile is the name of the index in the client directory.
const IndexFile = "accesses.json"

// ErrNoAccess: no access with that ID.
var ErrNoAccess = errors.New("client: no such access")

// accessIDPattern matches the IDs of accesses (and so their directories).
var accessIDPattern = regexp.MustCompile(`^a-[0-9a-f]{12}$`)

func newAccessID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "a-" + hex.EncodeToString(b[:])
}

type indexEntry struct {
	ID      string    `json:"id"`
	AddedAt time.Time `json:"added_at"`
}

// pendingEntry is the directory of an accept that has not succeeded yet:
// its device key stays, so that accepting the same invite again (after a
// lost answer) proves the same key. One at a time.
type pendingEntry struct {
	ID        string `json:"id"`
	ClusterID string `json:"cluster_id"`
	DeviceID  string `json:"device_id"`
}

type index struct {
	Version  int           `json:"version"`
	Active   string        `json:"active,omitempty"`
	Accesses []indexEntry  `json:"accesses"`
	Pending  *pendingEntry `json:"pending,omitempty"`
}

func (x *index) find(id string) int {
	for i, e := range x.Accesses {
		if e.ID == id {
			return i
		}
	}
	return -1
}

// Accesses is the app's list of accesses.
type Accesses struct {
	dir  string
	data secret.Store
	keys func(dir string) KeyStore
	now  func() time.Time

	// opMu serializes the changes of the list (Accept, Use, Remove); mu
	// guards the index file and the clients, and is held only around disk
	// access, so List and Active do not wait for an enrollment.
	opMu    sync.Mutex
	mu      sync.Mutex
	clients map[string]*Client
	// listMu serializes storing list files with pruning them (taken
	// before mu): a file saved for settings not yet written is not pruned.
	listMu sync.Mutex
	tunnel tunnelFunc // nil: each client's default

	// updMu: one update of downloaded lists at a time (lists.go); loading
	// counts the downloads under way by cache key.
	updMu   sync.Mutex
	loadMu  sync.Mutex
	loading map[string]int
	// roots replaces the system's roots for list downloads (tests).
	roots *x509.CertPool
}

// SetListRoots replaces the system's certificate roots for list downloads
// (tests: a source with its own CA).
func (a *Accesses) SetListRoots(p *x509.CertPool) { a.roots = p }

// OpenAccesses opens the access list in dir (the store data keeps the
// index and the state files, keys(accessDir) the device key of each
// access). Directories that look like accesses but are not in the index
// (a removal or an accept interrupted by a crash) are deleted.
func OpenAccesses(dir string, data secret.Store, keys func(dir string) KeyStore) (*Accesses, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a := &Accesses{dir: dir, data: data, keys: keys, now: time.Now, clients: map[string]*Client{}}
	if x, err := a.readIndex(); err == nil {
		a.dropOrphans(x)
	}
	return a, nil
}

// SetTunnel replaces how every access opens its temporary tunnels (tests).
func (a *Accesses) SetTunnel(open func(profileJSON string) (dial dialFunc, stop func(), err error)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tunnel = open
	for _, c := range a.clients {
		c.SetTunnel(open)
	}
}

func (a *Accesses) indexPath() string { return filepath.Join(a.dir, IndexFile) }

// readIndex reads the index; none yet is an empty list. A damaged one is
// ErrCorruptState.
func (a *Accesses) readIndex() (*index, error) {
	return readIndex(a.dir, a.data)
}

func readIndex(dir string, data secret.Store) (*index, error) {
	b, err := data.Read(filepath.Join(dir, IndexFile))
	if errors.Is(err, os.ErrNotExist) {
		return &index{Version: 1}, nil
	} else if err != nil {
		return nil, fmt.Errorf("client: %s: %w", IndexFile, corruptState(err))
	}
	var x index
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, fmt.Errorf("%w (%s is not valid JSON)", ErrCorruptState, IndexFile)
	}
	if x.Version != 1 {
		return nil, fmt.Errorf("%w (%s: unknown version %d)", ErrCorruptState, IndexFile, x.Version)
	}
	for _, e := range x.Accesses {
		if !accessIDPattern.MatchString(e.ID) {
			return nil, fmt.Errorf("%w (%s: bad access ID)", ErrCorruptState, IndexFile)
		}
	}
	if x.Pending != nil && !accessIDPattern.MatchString(x.Pending.ID) {
		x.Pending = nil
	}
	return &x, nil
}

func writeIndex(dir string, data secret.Store, x *index) error {
	x.Version = 1
	if x.Accesses == nil {
		x.Accesses = []indexEntry{}
	}
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	return data.Write(filepath.Join(dir, IndexFile), b)
}

func (a *Accesses) writeIndex(x *index) error { return writeIndex(a.dir, a.data, x) }

// dropOrphans deletes access directories the index does not name.
func (a *Accesses) dropOrphans(x *index) {
	ents, err := os.ReadDir(a.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !accessIDPattern.MatchString(e.Name()) {
			continue
		}
		if x.find(e.Name()) >= 0 || (x.Pending != nil && x.Pending.ID == e.Name()) {
			continue
		}
		os.RemoveAll(filepath.Join(a.dir, e.Name()))
	}
}

// client returns the Client of an access directory; a.mu held.
func (a *Accesses) clientLocked(id string) *Client {
	if c := a.clients[id]; c != nil {
		return c
	}
	d := filepath.Join(a.dir, id)
	c := &Client{dir: d, keys: a.keys(d), data: a.data, tunnel: engineTunnel, now: a.now, listsDir: filepath.Join(a.dir, ListsDir)}
	if a.tunnel != nil {
		c.tunnel = a.tunnel
	}
	a.clients[id] = c
	return c
}

// Access is one entry of the list.
type Access struct {
	ID      string
	AddedAt time.Time
	Active  bool
	Client  *Client
}

// List returns the accesses in order.
func (a *Accesses) List() ([]Access, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, err := a.readIndex()
	if err != nil {
		return nil, err
	}
	out := make([]Access, 0, len(x.Accesses))
	for _, e := range x.Accesses {
		out = append(out, Access{ID: e.ID, AddedAt: e.AddedAt, Active: e.ID == x.Active, Client: a.clientLocked(e.ID)})
	}
	return out, nil
}

// Active returns the active access and its ID; ErrNotEnrolled if there is
// none.
func (a *Accesses) Active() (*Client, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, err := a.readIndex()
	if err != nil {
		return nil, "", err
	}
	if x.Active == "" || x.find(x.Active) < 0 {
		return nil, "", ErrNotEnrolled
	}
	return a.clientLocked(x.Active), x.Active, nil
}

// Get returns the access with that ID (ErrNoAccess if there is none).
func (a *Accesses) Get(id string) (*Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, err := a.readIndex()
	if err != nil {
		return nil, err
	}
	if x.find(id) < 0 {
		return nil, ErrNoAccess
	}
	return a.clientLocked(id), nil
}

// Use makes the access with that ID the active one.
func (a *Accesses) Use(id string) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	x, err := a.readIndex()
	if err != nil {
		return err
	}
	if x.find(id) < 0 {
		return ErrNoAccess
	}
	if x.Active == id {
		return nil
	}
	x.Active = id
	return a.writeIndex(x)
}

// Remove forgets the access with that ID: its directory (state, device
// key, pinned server) is deleted. If it was the active one, the first
// remaining access becomes active (none if it was the last). It returns
// the active access's ID afterwards. The device record on that network is
// not touched: it is that network's admin's.
func (a *Accesses) Remove(id string) (string, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.mu.Lock()
	x, err := a.readIndex()
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	i := x.find(id)
	if i < 0 {
		a.mu.Unlock()
		return "", ErrNoAccess
	}
	x.Accesses = append(x.Accesses[:i], x.Accesses[i+1:]...)
	if x.Active == id {
		x.Active = ""
		if len(x.Accesses) > 0 {
			x.Active = x.Accesses[0].ID
		}
	}
	// The index first: a crash before the directory is gone leaves an
	// orphan that the next open deletes, never an entry without data.
	if err := a.writeIndex(x); err != nil {
		a.mu.Unlock()
		return "", err
	}
	c := a.clientLocked(id)
	delete(a.clients, id)
	c.forget()
	a.mu.Unlock()
	a.PruneLists()
	return x.Active, nil
}

// WithLists runs fn (storing list files and the settings that refer to
// them) so that no pruning runs meanwhile, then prunes.
func (a *Accesses) WithLists(fn func() error) error {
	a.listMu.Lock()
	err := fn()
	a.listMu.Unlock()
	a.PruneLists()
	return err
}

// PruneLists deletes the list files no access refers to.
func (a *Accesses) PruneLists() {
	a.listMu.Lock()
	defer a.listMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if x, err := a.readIndex(); err == nil {
		a.pruneListsLocked(x)
	}
}

// pruneListsLocked deletes the list files no access of x refers to (by
// its settings or its network's rules); if an access's settings or state
// cannot be read, nothing is deleted.
func (a *Accesses) pruneListsLocked(x *index) {
	dir := filepath.Join(a.dir, ListsDir)
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		return
	}
	used := map[string]bool{}
	ids := make([]string, 0, len(x.Accesses)+1)
	for _, e := range x.Accesses {
		ids = append(ids, e.ID)
	}
	if x.Pending != nil {
		ids = append(ids, x.Pending.ID)
	}
	for _, id := range ids {
		s, err := a.clientLocked(id).Routing()
		if err != nil {
			return
		}
		for _, l := range s.Lists {
			used[listFileName(l)] = true
		}
		// The network's lists share the cache (network.go).
		nets, err := a.clientLocked(id).NetworkDownloads()
		if err != nil && !errors.Is(err, ErrNotEnrolled) {
			return
		}
		for _, l := range nets {
			used[listFileName(l)] = true
		}
	}
	for _, e := range ents {
		if !used[e.Name()] && !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// forget deletes the client's directory and makes later saves fail (a
// refresh running meanwhile must not write it back).
func (c *Client) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
	os.RemoveAll(c.dir)
}

// Accept accepts an invite and makes its access the active one. It
// returns the access's ID and its state (JSON).
//
// An access of the same network (the cluster ID the invite names) is
// updated instead of adding another: one of the same device (a new invite
// for this device, say after a reset), else one whose access has ended
// (revoked: the device or person was revoked, or the device was reset for
// another installation). That access keeps its device key; the new
// invite is enrolled first, and only then its profile replaces the stored
// one, so a failed accept leaves it as it was. Otherwise a new access is
// added, with a new device key: no key is shared between accesses.
func (a *Accesses) Accept(link string) (string, string, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	inv, err := profile.ParseInviteLink(link)
	if err != nil {
		return "", "", err
	}
	if !a.now().Before(inv.ExpiresAt) {
		return "", "", ErrInviteExpired
	}
	a.mu.Lock()
	x, err := a.readIndex()
	if errors.Is(err, ErrCorruptState) {
		// A damaged index: the access directories are still there; a new
		// invite is the way out, as for a damaged state.
		x, err = a.rebuildIndexLocked()
	}
	if err != nil {
		a.mu.Unlock()
		return "", "", err
	}
	target := a.matchLocked(x, inv.ClusterID(), inv.DeviceID)
	adding := target == ""
	if adding {
		if p := x.Pending; p != nil && p.ClusterID == inv.ClusterID() && p.DeviceID == inv.DeviceID {
			target = p.ID
		} else {
			if p != nil {
				a.dropDirLocked(p.ID)
			}
			target = newAccessID()
			x.Pending = &pendingEntry{ID: target, ClusterID: inv.ClusterID(), DeviceID: inv.DeviceID}
			// Recorded before the directory exists: a crash leaves no
			// directory the next open would not know.
			if err := a.writeIndex(x); err != nil {
				a.mu.Unlock()
				return "", "", err
			}
		}
	}
	c := a.clientLocked(target)
	a.mu.Unlock()

	out, err := c.accept(link, true)
	if err != nil {
		return "", "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if x, err = a.readIndex(); err != nil {
		return "", "", err
	}
	if adding {
		x.Pending = nil
		if x.find(target) < 0 {
			x.Accesses = append(x.Accesses, indexEntry{ID: target, AddedAt: a.now().UTC()})
		}
	}
	x.Active = target
	if err := a.writeIndex(x); err != nil {
		return "", "", err
	}
	return target, out, nil
}

// matchLocked finds the access an invite of cluster/device updates: the
// same device first, else an ended access of the same network.
func (a *Accesses) matchLocked(x *index, cluster, device string) string {
	ended := ""
	for _, e := range x.Accesses {
		c := a.clientLocked(e.ID)
		c.mu.Lock()
		s, err := c.load()
		c.mu.Unlock()
		if err != nil || s.clusterID() != cluster {
			continue
		}
		if s.DeviceID == device {
			return e.ID
		}
		if ended == "" && s.Status.State == clientapi.StateRevoked {
			ended = e.ID
		}
	}
	return ended
}

func (a *Accesses) dropDirLocked(id string) {
	if c := a.clients[id]; c != nil {
		delete(a.clients, id)
		c.forget()
		return
	}
	os.RemoveAll(filepath.Join(a.dir, id))
}

// rebuildIndexLocked makes a new index from the access directories that
// hold a state (in name order, the first active until the accept that
// follows chooses its own).
func (a *Accesses) rebuildIndexLocked() (*index, error) {
	x := &index{Version: 1}
	ents, err := os.ReadDir(a.dir)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range ents {
		if e.IsDir() && accessIDPattern.MatchString(e.Name()) {
			if _, err := os.Stat(filepath.Join(a.dir, e.Name(), stateFile)); err == nil {
				ids = append(ids, e.Name())
			}
		}
	}
	sort.Strings(ids)
	now := a.now().UTC()
	for _, id := range ids {
		x.Accesses = append(x.Accesses, indexEntry{ID: id, AddedAt: now})
	}
	if len(ids) > 0 {
		x.Active = ids[0]
	}
	if err := a.writeIndex(x); err != nil {
		return nil, err
	}
	return x, nil
}

// MigrateSingle brings a client directory of storage format 2 — one
// access: dir/state.json and dir/device.key — to the list: that access
// becomes the first one, active, with the same device key, state and
// pinned server (nothing is enrolled again).
//
// Crash safety: the index naming the new access is written (atomically)
// before anything moves; then each file is renamed into the access's
// directory, which is atomic within a file system and does not rewrite
// it (the sealed bytes stay valid: their authenticated name is the base
// name, the same in both places). At any moment each file exists exactly
// once, in the old or the new place. Running it again after an
// interruption reads the index written before and moves what is left.
// The directories are flushed before it returns, so the caller may then
// record the new format.
//
// A device key without a state (an accept that never succeeded) gives no
// access and is deleted. hook, if set (tests), runs before each step with
// its file name; an error stops the migration there, as a crash would.
func MigrateSingle(dir string, data secret.Store, hook func(name string) error) error {
	statePath, keyPath := filepath.Join(dir, stateFile), filepath.Join(dir, deviceKeyFile)
	hasState, hasKey := exists(statePath), exists(keyPath)
	if !hasState {
		if hasKey {
			if hook != nil {
				if err := hook(deviceKeyFile); err != nil {
					return err
				}
			}
			if err := os.Remove(keyPath); err != nil {
				return err
			}
			return secret.SyncDir(dir)
		}
		return nil
	}
	x, err := readIndex(dir, data)
	if err != nil {
		return err
	}
	if len(x.Accesses) == 0 {
		if hook != nil {
			if err := hook(IndexFile); err != nil {
				return err
			}
		}
		id := newAccessID()
		x.Accesses = []indexEntry{{ID: id, AddedAt: time.Now().UTC()}}
		x.Active = id
		if err := writeIndex(dir, data, x); err != nil {
			return err
		}
		if err := secret.SyncDir(dir); err != nil {
			return err
		}
	}
	id := x.Accesses[0].ID
	adir := filepath.Join(dir, id)
	if err := os.MkdirAll(adir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{deviceKeyFile, stateFile} {
		from := filepath.Join(dir, name)
		if !exists(from) {
			continue
		}
		if hook != nil {
			if err := hook(name); err != nil {
				return err
			}
		}
		if err := os.Rename(from, filepath.Join(adir, name)); err != nil {
			return err
		}
	}
	if err := secret.SyncDir(adir); err != nil {
		return err
	}
	return secret.SyncDir(dir)
}

// deviceKeyFile is the device key's name in a client directory (the app's
// sealed key store and FileKeyStore use it).
const deviceKeyFile = "device.key"

// DeviceKeyFile is deviceKeyFile for the app's key store.
const DeviceKeyFile = deviceKeyFile

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Probe checks the first server of an engine profile through a temporary
// tunnel (Client.Probe), with the tunnels of the accesses.
func (a *Accesses) Probe(ctx context.Context, profileJSON string) (time.Duration, error) {
	a.mu.Lock()
	c := &Client{tunnel: engineTunnel}
	if a.tunnel != nil {
		c.tunnel = a.tunnel
	}
	a.mu.Unlock()
	return c.Probe(ctx, profileJSON)
}

// Match returns the access an invite would update (Accept): "" if it
// would add a new one.
func (a *Accesses) Match(link string) (string, error) {
	inv, err := profile.ParseInviteLink(link)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	x, err := a.readIndex()
	if err != nil {
		return "", err
	}
	return a.matchLocked(x, inv.ClusterID(), inv.DeviceID), nil
}

// DeviceKeyID is the ID of the access's device public key ("" if it has
// none yet); it tells keys apart without showing them.
func (c *Client) DeviceKeyID() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	seed, err := c.keys.LoadDeviceKey()
	if err != nil || len(seed) == 0 {
		return "", err
	}
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("%w (device key)", ErrCorruptState)
	}
	return string(state.KeyIDOf(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))), nil
}
