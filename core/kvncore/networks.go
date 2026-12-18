package kvncore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"kvn/core/internal/callapi"
	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/secret"
)

// Managed networks (storage format 3; issue #17, part 3). The admin data
// of each network this device manages is an admin home of its own:
//
//	base_dir/admins/networks.json   the index: order and the active network
//	base_dir/admins/<id>/           an admin home (keys, records, servers, ...)
//	base_dir/admins/<id>.takeover/  a takeover in progress (adminops)
//	base_dir/admins/<id>.previous-<time>/, <id>.damaged-<time>/  set aside
//
// The index holds no secrets (IDs and times) and is sealed like the data
// files. An entry may name a directory that does not exist or is empty:
// a vacant slot, where the next network is created, joined or recovered
// (as admin/ was before format 3). Vacant slots are not shown in
// cluster.list; the active entry is one when the device manages no
// network.
//
// The admin methods work on the active network; each call is bound to the
// network that was active when it started (its *adminops.Admin), so a
// switch never moves a running call or operation to another network.

const (
	adminsDir    = "admins"
	networksFile = "networks.json"
)

var (
	networkIDPattern = regexp.MustCompile(`^n-[0-9a-f]{12}$`)
	// networkDirPattern: a network's home or its takeover in progress.
	networkDirPattern = regexp.MustCompile(`^(n-[0-9a-f]{12})(\.takeover)?$`)
)

func newNetworkID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "n-" + hex.EncodeToString(b[:])
}

type networkEntry struct {
	ID      string    `json:"id"`
	AddedAt time.Time `json:"added_at"`
}

type networkIndex struct {
	Version  int            `json:"version"`
	Active   string         `json:"active,omitempty"`
	Networks []networkEntry `json:"networks"`
}

func (x *networkIndex) find(id string) int {
	for i, e := range x.Networks {
		if e.ID == id {
			return i
		}
	}
	return -1
}

func readNetworks(baseDir string, s secret.Store) (*networkIndex, error) {
	b, err := s.Read(filepath.Join(baseDir, adminsDir, networksFile))
	if errors.Is(err, os.ErrNotExist) {
		return &networkIndex{Version: 1}, nil
	} else if err != nil {
		return nil, err
	}
	var x networkIndex
	if err := json.Unmarshal(b, &x); err != nil || x.Version != 1 {
		return nil, fmt.Errorf("%s: not a valid network index", networksFile)
	}
	for _, e := range x.Networks {
		if !networkIDPattern.MatchString(e.ID) {
			return nil, fmt.Errorf("%s: bad network ID", networksFile)
		}
	}
	return &x, nil
}

func writeNetworks(baseDir string, s secret.Store, x *networkIndex) error {
	x.Version = 1
	if x.Networks == nil {
		x.Networks = []networkEntry{}
	}
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(baseDir, adminsDir), 0o700); err != nil {
		return err
	}
	return s.Write(filepath.Join(baseDir, adminsDir, networksFile), b)
}

// loadNetworks reads the index and makes sure it has an active entry
// (writing it if it had to make one: the first slot).
//
// A damaged index holds nothing that cannot be found again: it is made
// anew from the network directories (in name order; a network whose home
// is set aside by an interrupted takeover counts by its takeover
// directory), which are the data.
func loadNetworks(baseDir string, s secret.Store) (*networkIndex, error) {
	x, err := readNetworks(baseDir, s)
	if err != nil {
		x = &networkIndex{Version: 1}
		ents, _ := os.ReadDir(filepath.Join(baseDir, adminsDir))
		for _, e := range ents {
			m := networkDirPattern.FindStringSubmatch(e.Name())
			if e.IsDir() && m != nil && x.find(m[1]) < 0 {
				x.Networks = append(x.Networks, networkEntry{ID: m[1], AddedAt: time.Now().UTC()})
			}
		}
	}
	if x.Active == "" || x.find(x.Active) < 0 {
		if len(x.Networks) == 0 {
			x.Networks = []networkEntry{{ID: newNetworkID(), AddedAt: time.Now().UTC()}}
		}
		x.Active = x.Networks[0].ID
		if err := writeNetworks(baseDir, s, x); err != nil {
			return nil, err
		}
	}
	return x, nil
}

// activeHomeDir returns the directory of the active managed network's
// admin home, making the first slot if the index has none.
func activeHomeDir(baseDir string, s secret.Store) (string, error) {
	x, err := loadNetworks(baseDir, s)
	if err != nil {
		return "", err
	}
	return filepath.Join(baseDir, adminsDir, x.Active), nil
}

// networks is the list of managed networks of an open core.
type networks struct {
	baseDir string
	store   secret.Store
	// newAdmin makes the Admin of a network's home directory.
	newAdmin func(dir string) *adminops.Admin

	// listMu serializes the changes of the list and of the active network
	// (cluster.use, cluster.create, admin.join, admin.join_cancel,
	// admin.leave, the start of cluster.recover and cluster.takeover) and
	// the start of every operation bound to a network, so that the busy
	// rule below holds.
	listMu sync.Mutex

	mu     sync.Mutex // guards the fields below and the index file
	admins map[string]*adminops.Admin
	// bound counts the running operations that work on one network and
	// stop the list from changing (server.add, server.upgrade,
	// cluster.recover, cluster.takeover): while one runs, cluster.use,
	// cluster.create, admin.join and admin.leave answer busy.
	// admin.join_wait is not counted: it waits in the background for its
	// own network, which nothing else writes to.
	bound int
	// reserved are slots a starting operation took (cluster.recover into a
	// new network) before it wrote anything there: not vacant for others.
	reserved map[string]bool
	// setup, if set, configures every Admin made (tests).
	setup func(*adminops.Admin)
}

func newNetworks(baseDir string, s secret.Store, newAdmin func(string) *adminops.Admin) (*networks, error) {
	n := &networks{baseDir: baseDir, store: s, newAdmin: newAdmin, admins: map[string]*adminops.Admin{}, reserved: map[string]bool{}}
	if _, err := loadNetworks(baseDir, s); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *networks) dir(id string) string { return filepath.Join(n.baseDir, adminsDir, id) }

// adminLocked returns the Admin of network id (one per network, kept, so
// that its lock covers every call on that home); n.mu is held.
func (n *networks) adminLocked(id string) *adminops.Admin {
	a := n.admins[id]
	if a == nil {
		a = n.newAdmin(n.dir(id))
		if n.setup != nil {
			n.setup(a)
		}
		n.admins[id] = a
	}
	return a
}

// setSetup sets the test hook and applies it to the Admins made so far.
func (n *networks) setSetup(f func(*adminops.Admin)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.setup = f
	for _, a := range n.admins {
		f(a)
	}
}

// active returns the active network and its Admin.
func (n *networks) active() (string, *adminops.Admin, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	x, err := loadNetworks(n.baseDir, n.store)
	if err != nil {
		return "", nil, err
	}
	return x.Active, n.adminLocked(x.Active), nil
}

// get returns network id's Admin: not_found if the list has no such
// network (or only a vacant slot).
func (n *networks) get(id string) (*adminops.Admin, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	x, err := loadNetworks(n.baseDir, n.store)
	if err != nil {
		return nil, err
	}
	if !networkIDPattern.MatchString(id) || x.find(id) < 0 || n.vacantLocked(id) {
		return nil, callapi.Errorf(callapi.CodeNotFound, "this device manages no network %q", id)
	}
	return n.adminLocked(id), nil
}

// index returns a copy of the index.
func (n *networks) index() (*networkIndex, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return loadNetworks(n.baseDir, n.store)
}

// vacant reports whether network id's slot holds nothing: its directory
// is missing or empty, no takeover is in progress next to it, and no
// starting operation took it.
func (n *networks) vacantLocked(id string) bool {
	if n.reserved[id] {
		return false
	}
	return dirEmpty(n.dir(id)) && !isDir(n.dir(id)+".takeover")
}

// dirEmpty: the directory does not exist or has no entries.
func dirEmpty(dir string) bool {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	return err == nil && len(ents) == 0
}

// slot returns a vacant slot for a new network: the active entry if it
// is one, else another vacant entry, else a new entry (written to the
// index before anything is written into its directory). With reserve the
// slot is kept from others until release. The active network does not
// change.
func (n *networks) slot(reserve bool) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	x, err := loadNetworks(n.baseDir, n.store)
	if err != nil {
		return "", err
	}
	id := ""
	if n.vacantLocked(x.Active) {
		id = x.Active
	} else {
		for _, e := range x.Networks {
			if n.vacantLocked(e.ID) {
				id = e.ID
				break
			}
		}
	}
	if id == "" {
		id = newNetworkID()
		x.Networks = append(x.Networks, networkEntry{ID: id, AddedAt: time.Now().UTC()})
		if err := writeNetworks(n.baseDir, n.store, x); err != nil {
			return "", err
		}
		if err := secret.SyncDir(filepath.Join(n.baseDir, adminsDir)); err != nil {
			return "", err
		}
	}
	if reserve {
		n.reserved[id] = true
	}
	return id, nil
}

func (n *networks) release(id string) {
	n.mu.Lock()
	delete(n.reserved, id)
	n.mu.Unlock()
}

// use makes network id the active one and drops the other vacant slots.
// It reports whether the active network changed.
func (n *networks) use(id string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	x, err := loadNetworks(n.baseDir, n.store)
	if err != nil {
		return false, err
	}
	if x.find(id) < 0 {
		return false, callapi.Errorf(callapi.CodeNotFound, "this device manages no network %q", id)
	}
	changed := x.Active != id
	x.Active = id
	n.pruneLocked(x)
	return changed, writeNetworks(n.baseDir, n.store, x)
}

// remove drops network id from the list (its home is gone: set aside or
// emptied). If it was active, the first network left becomes active, or a
// vacant slot if there is none. It returns the active network.
func (n *networks) remove(id string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	x, err := loadNetworks(n.baseDir, n.store)
	if err != nil {
		return "", err
	}
	if i := x.find(id); i >= 0 && n.vacantLocked(id) {
		x.Networks = append(x.Networks[:i], x.Networks[i+1:]...)
		os.Remove(n.dir(id)) // an empty directory only
		delete(n.admins, id)
	}
	if x.Active == id || x.find(x.Active) < 0 {
		x.Active = ""
		for _, e := range x.Networks {
			if !n.vacantLocked(e.ID) {
				x.Active = e.ID
				break
			}
		}
		if x.Active == "" {
			for _, e := range x.Networks {
				if !n.reserved[e.ID] {
					x.Active = e.ID
					break
				}
			}
		}
		if x.Active == "" {
			e := networkEntry{ID: newNetworkID(), AddedAt: time.Now().UTC()}
			x.Networks = append(x.Networks, e)
			x.Active = e.ID
		}
	}
	n.pruneLocked(x)
	return x.Active, writeNetworks(n.baseDir, n.store, x)
}

// pruneLocked drops the vacant entries other than the active one (only
// empty directories are removed).
func (n *networks) pruneLocked(x *networkIndex) {
	kept := x.Networks[:0]
	for _, e := range x.Networks {
		if e.ID != x.Active && n.vacantLocked(e.ID) {
			os.Remove(n.dir(e.ID))
			delete(n.admins, e.ID)
			continue
		}
		kept = append(kept, e)
	}
	x.Networks = kept
}

// startBound counts an operation that works on one network (see bound).
func (n *networks) startBound() {
	n.mu.Lock()
	n.bound++
	n.mu.Unlock()
}

func (n *networks) endBound() {
	n.mu.Lock()
	n.bound--
	n.mu.Unlock()
}

// checkQuiet answers busy while an operation bound to a network runs; the
// caller holds listMu.
func (n *networks) checkQuiet() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.bound > 0 {
		return callapi.Errorf(callapi.CodeBusy, "an operation on a network (a server being set up or upgraded, a recovery, a takeover) is running; wait for it to finish")
	}
	return nil
}

// Network states of cluster.list.
const (
	netReady      = "ready"      // a network this device manages
	netJoining    = "joining"    // waiting to become an admin device (admin.join)
	netRecovering = "recovering" // a root recovery into this slot did not finish
	netTakeover   = "takeover"   // "become the main device" stopped between its renames
	netDamaged    = "damaged"    // a file of the home cannot be read
)

// Roles of a ready network.
const (
	roleMain    = "main"     // the root key
	roleCoOwner = "co_owner" // a second admin device with server login
	roleHelper  = "helper"   // a second admin device without it
)

// networkInfo is an entry of cluster.list.
type networkInfo struct {
	ID        string    `json:"id"`
	Active    bool      `json:"active"`
	AddedAt   time.Time `json:"added_at"`
	State     string    `json:"state"`
	ClusterID string    `json:"cluster_id,omitempty"`
	Name      string    `json:"name,omitempty"`
	Role      string    `json:"role,omitempty"`
	Servers   int       `json:"servers"`
	Clients   int       `json:"clients"`
	Devices   int       `json:"devices"`
	SSH       bool      `json:"ssh"`
	// SetupUnfinished: this device made the network (root key) and it has
	// no server, person or device yet, nor a recovery behind it (issue
	// #16: the app offers to continue setting it up, no admin tabs).
	SetupUnfinished bool `json:"setup_unfinished,omitempty"`
	// Takeover: "become the main device" did not finish (run
	// cluster.takeover on this network again).
	Takeover bool                   `json:"takeover,omitempty"`
	Recovery *adminops.RecoveryInfo `json:"recovery,omitempty"`
	Join     *adminops.JoinInfo     `json:"join,omitempty"`
	// OldClusterID: the network a recovery that did not finish moves
	// servers from (state recovering).
	OldClusterID string         `json:"old_cluster_id,omitempty"`
	Error        *callapi.Error `json:"error,omitempty"`
}

// describe reads what network id is from its home, without the network.
// ok is false for a vacant slot (not listed).
func (n *networks) describe(id string, a *adminops.Admin) (info networkInfo, ok bool) {
	info = networkInfo{ID: id}
	n.mu.Lock()
	vacant := n.vacantLocked(id)
	n.mu.Unlock()
	if vacant {
		return info, false
	}
	h := a.Home
	takeover := &admin.Home{Dir: h.Dir + ".takeover", Secrets: h.Secrets, Data: h.Data}
	fail := func(err error) (networkInfo, bool) {
		code := classify(err)
		if code == "" {
			code = callapi.CodeFailed
		}
		info.State, info.Error = netDamaged, &callapi.Error{Code: code, Message: err.Error()}
		return info, true
	}
	switch {
	case !h.Initialized() && takeover.Initialized():
		info.State, info.Takeover = netTakeover, true
		if cfg, err := takeover.Config(); err == nil {
			info.ClusterID, info.Name, info.Role, info.SSH = cfg.ClusterID, cfg.ClusterName, roleMain, true
		}
		return info, true
	case !h.Initialized() && h.JoinPending():
		st, err := a.ClusterState(context.Background())
		if err != nil {
			return fail(err)
		}
		info.State, info.Join = netJoining, st.Join
		if st.Join != nil {
			info.ClusterID, info.Name, info.SSH = st.Join.ClusterID, st.Join.ClusterName, st.Join.SSH
		}
		return info, true
	case !h.Initialized():
		if err := h.Check(); err != nil {
			return fail(err)
		}
		var st struct {
			OldClusterID string `json:"old_cluster_id"`
		}
		_ = h.RecoveryState(&st)
		if fileExists(filepath.Join(h.Dir, "recovery.key")) || st.OldClusterID != "" {
			info.State, info.OldClusterID = netRecovering, st.OldClusterID
			return info, true
		}
		// Leftovers of a cluster.create that stopped before the admin key
		// was written: nothing to show or to continue.
		return info, false
	}
	st, err := a.ClusterState(context.Background())
	if err != nil {
		return fail(err)
	}
	info.State, info.ClusterID, info.Name = netReady, st.ID, st.Name
	info.Servers, info.Clients, info.Devices, info.SSH = st.Servers, st.Clients, st.Devices, st.SSH
	info.Recovery, info.Takeover = st.Recovery, isDir(takeover.Dir)
	switch {
	case st.Root:
		info.Role = roleMain
	case st.SSH:
		info.Role = roleCoOwner
	default:
		info.Role = roleHelper
	}
	info.SetupUnfinished = st.Root && st.Servers == 0 && st.Clients == 0 && st.Devices == 0 && st.Recovery == nil
	return info, true
}

// list describes the networks (vacant slots left out), in the order they
// were added.
func (n *networks) list() ([]networkInfo, string, error) {
	x, err := n.index()
	if err != nil {
		return nil, "", err
	}
	out := []networkInfo{}
	active := ""
	for _, e := range x.Networks {
		n.mu.Lock()
		a := n.adminLocked(e.ID)
		n.mu.Unlock()
		info, ok := n.describe(e.ID, a)
		if !ok {
			continue
		}
		info.AddedAt = e.AddedAt
		if e.ID == x.Active {
			info.Active, active = true, e.ID
		}
		out = append(out, info)
	}
	return out, active, nil
}

// migrateAdminHome moves the admin home of storage format 2 (base_dir/admin
// and a takeover in progress next to it, base_dir/admin.takeover) to the
// first managed network. The index naming it is written first; then each
// directory is renamed into place: a rename is atomic and moves the
// directory with every file in it untouched (the sealed files stay valid:
// their authenticated name is the base name). Run again after an
// interruption, it reads the index written before and moves what is left.
// Homes set aside earlier (admin.previous-*, admin.damaged-*) stay where
// they are: nothing reads them.
func migrateAdminHome(baseDir string, s secret.Store) error {
	home := filepath.Join(baseDir, "admin")
	takeover := home + ".takeover"
	hasHome, hasTakeover := isDir(home), isDir(takeover)
	if !hasHome && !hasTakeover {
		return nil
	}
	x, err := readNetworks(baseDir, s)
	if err != nil {
		return err
	}
	if len(x.Networks) == 0 {
		if err := hook("admins/" + networksFile); err != nil {
			return err
		}
		id := newNetworkID()
		x.Networks = []networkEntry{{ID: id, AddedAt: time.Now().UTC()}}
		x.Active = id
		if err := writeNetworks(baseDir, s, x); err != nil {
			return err
		}
		if err := secret.SyncDir(filepath.Join(baseDir, adminsDir)); err != nil {
			return err
		}
	}
	dest := filepath.Join(baseDir, adminsDir, x.Networks[0].ID)
	for _, m := range []struct{ from, to string }{{home, dest}, {takeover, dest + ".takeover"}} {
		if !isDir(m.from) {
			continue
		}
		if err := hook(filepath.Base(m.from)); err != nil {
			return err
		}
		if err := os.Rename(m.from, m.to); err != nil {
			return err
		}
	}
	if err := secret.SyncDir(filepath.Join(baseDir, adminsDir)); err != nil {
		return err
	}
	return secret.SyncDir(baseDir)
}

func hook(step string) error {
	if migrateHook != nil {
		return migrateHook(step)
	}
	return nil
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
