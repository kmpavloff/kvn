package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"kvn/core/profile"
)

// Split tunnelling by app (docs/M5.md, 3.2 and 10.1; Android). One
// setting for the whole device, not per access — it is a property of the
// phone, not of a network:
//
//	<client dir>/apps.json   mode and the selected packages
//
// It goes through the store of the state files (the app seals it: which
// apps are installed is personal); a missing file is the default (every
// app through the VPN), so the storage format stays 3. The core only keeps
// it: the platform reads it whenever it builds its TUN (routing.apps_get)
// and applies it (VpnService.Builder).

// AppsFile is the name of the per-app settings in the client directory.
const AppsFile = "apps.json"

// Per-app modes.
const (
	// AppsAll: every app goes through the VPN (the default).
	AppsAll = "all"
	// AppsExclude: every app but the selected ones.
	AppsExclude = "exclude"
	// AppsOnly: only the selected apps.
	AppsOnly = "only"
)

// MaxApps bounds the selected packages: far more than the launcher apps
// of a phone, small enough for the TUN to be built at once (each package
// is one call to the package manager).
const MaxApps = 1000

// maxPackageLen bounds a package name (Android allows long ones; none
// that long is real).
const maxPackageLen = 255

// packagePattern is the syntax of an Android package name: two or more
// segments separated by dots, each a letter followed by letters, digits
// or underscores.
var packagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

// ErrAppsEmpty: "only the selected apps" without any app (the VPN would
// carry nothing).
var ErrAppsEmpty = errors.New("client: the mode \"only\" needs at least one app")

// Apps is the per-app setting.
type Apps struct {
	Version  int      `json:"version"`
	Mode     string   `json:"mode"`
	Packages []string `json:"packages"`
}

// DefaultApps is every app through the VPN, nothing selected.
func DefaultApps() *Apps { return &Apps{Version: 1, Mode: AppsAll, Packages: []string{}} }

// ValidPackage reports whether p is a syntactically valid package name.
func ValidPackage(p string) bool { return len(p) <= maxPackageLen && packagePattern.MatchString(p) }

// Normalize sorts the packages and drops duplicates (their order means
// nothing; a sorted list compares as a set).
func (a *Apps) Normalize() {
	a.Version = 1
	if a.Packages == nil {
		a.Packages = []string{}
	}
	slices.Sort(a.Packages)
	a.Packages = slices.Compact(a.Packages)
}

// Validate checks the mode, the package names, the limit
// (*profile.LimitError) and that "only" has an app (ErrAppsEmpty). The
// packages stay stored in "all", so that the selection comes back with
// its mode.
func (a *Apps) Validate() error {
	switch a.Mode {
	case AppsAll, AppsExclude, AppsOnly:
	default:
		return fmt.Errorf("client: unknown apps mode %q", a.Mode)
	}
	for i, p := range a.Packages {
		if !ValidPackage(p) {
			return fmt.Errorf("client: package %d is not a package name", i+1)
		}
	}
	if len(a.Packages) > MaxApps {
		return &profile.LimitError{What: "apps", N: len(a.Packages), Max: MaxApps, Key: profile.LimitPackages}
	}
	if a.Mode == AppsOnly && len(a.Packages) == 0 {
		return ErrAppsEmpty
	}
	return nil
}

func (a *Accesses) appsPath() string { return filepath.Join(a.dir, AppsFile) }

// Apps returns the per-app setting (the default if there is none). A file
// that cannot be read is ErrCorruptState; the platform then sends every
// app through the VPN.
func (a *Accesses) Apps() (*Apps, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := a.data.Read(a.appsPath())
	if errors.Is(err, os.ErrNotExist) {
		return DefaultApps(), nil
	} else if err != nil {
		return nil, fmt.Errorf("client: %s: %w", AppsFile, corruptState(err))
	}
	var s Apps
	if err := json.Unmarshal(b, &s); err != nil || s.Version != 1 {
		return nil, fmt.Errorf("%w (%s cannot be read)", ErrCorruptState, AppsFile)
	}
	s.Normalize()
	if s.Validate() != nil {
		return nil, fmt.Errorf("%w (%s holds an invalid setting)", ErrCorruptState, AppsFile)
	}
	return &s, nil
}

// SetApps validates and stores the per-app setting (it replaces a damaged
// file).
func (a *Accesses) SetApps(s *Apps) error {
	s.Normalize()
	if err := s.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return err
	}
	return a.data.Write(a.appsPath(), b)
}
