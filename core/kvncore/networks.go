package kvncore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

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
// files. Its active entry may name a directory that does not exist or is
// not initialized yet: the slot where the next network is created, joined
// or recovered, as admin/ was before format 3.

const (
	adminsDir    = "admins"
	networksFile = "networks.json"
)

var networkIDPattern = regexp.MustCompile(`^n-[0-9a-f]{12}$`)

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

// activeHomeDir returns the directory of the active managed network's
// admin home, making the first slot if the index has none.
//
// A damaged index holds nothing that cannot be found again: it is made
// anew from the network directories (in name order), which are the data.
func activeHomeDir(baseDir string, s secret.Store) (string, error) {
	x, err := readNetworks(baseDir, s)
	if err != nil {
		x = &networkIndex{Version: 1}
		ents, _ := os.ReadDir(filepath.Join(baseDir, adminsDir))
		for _, e := range ents {
			if e.IsDir() && networkIDPattern.MatchString(e.Name()) {
				x.Networks = append(x.Networks, networkEntry{ID: e.Name(), AddedAt: time.Now().UTC()})
			}
		}
	}
	if x.Active == "" || x.find(x.Active) < 0 {
		if len(x.Networks) == 0 {
			x.Networks = []networkEntry{{ID: newNetworkID(), AddedAt: time.Now().UTC()}}
		}
		x.Active = x.Networks[0].ID
		if err := writeNetworks(baseDir, s, x); err != nil {
			return "", err
		}
	}
	return filepath.Join(baseDir, adminsDir, x.Active), nil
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
