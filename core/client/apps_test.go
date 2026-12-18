package client

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"kvn/core/profile"
)

// The per-app setting (docs/M5.md, 10.1): defaults, normalization,
// validation, and a damaged file reported as such and replaced by a save.
func TestAppsStorage(t *testing.T) {
	dir := t.TempDir()
	a := openAccesses(t, dir, nil)
	s, err := a.Apps()
	if err != nil || s.Mode != AppsAll || len(s.Packages) != 0 || s.Packages == nil {
		t.Fatalf("defaults: %+v %v", s, err)
	}
	if err := a.SetApps(&Apps{Mode: AppsExclude, Packages: []string{"org.example.b", "org.example.a", "org.example.b"}}); err != nil {
		t.Fatal(err)
	}
	s, err = a.Apps()
	if err != nil || s.Mode != AppsExclude || len(s.Packages) != 2 || s.Packages[0] != "org.example.a" || s.Version != 1 {
		t.Fatalf("stored: %+v %v", s, err)
	}
	// A new Accesses on the same directory reads the same.
	if s2, err := openAccesses(t, dir, nil).Apps(); err != nil || s2.Mode != AppsExclude || len(s2.Packages) != 2 {
		t.Fatalf("reopened: %+v %v", s2, err)
	}

	many := make([]string, MaxApps+1)
	for i := range many {
		many[i] = "org.example.app" + strconv.Itoa(i)
	}
	var le *profile.LimitError
	for name, c := range map[string]struct {
		apps Apps
		ok   func(error) bool
	}{
		"unknown mode":    {Apps{Mode: "some"}, func(err error) bool { return err != nil && !errors.Is(err, ErrAppsEmpty) }},
		"only, no apps":   {Apps{Mode: AppsOnly}, func(err error) bool { return errors.Is(err, ErrAppsEmpty) }},
		"one segment":     {Apps{Mode: AppsExclude, Packages: []string{"chrome"}}, func(err error) bool { return err != nil }},
		"path":            {Apps{Mode: AppsExclude, Packages: []string{"../org.example"}}, func(err error) bool { return err != nil }},
		"digit first":     {Apps{Mode: AppsExclude, Packages: []string{"org.1example"}}, func(err error) bool { return err != nil }},
		"empty segment":   {Apps{Mode: AppsExclude, Packages: []string{"org..example"}}, func(err error) bool { return err != nil }},
		"too many":        {Apps{Mode: AppsExclude, Packages: many}, func(err error) bool { return errors.As(err, &le) && le.Max == MaxApps }},
		"too long a name": {Apps{Mode: AppsOnly, Packages: []string{"org." + longSegment(260)}}, func(err error) bool { return err != nil }},
	} {
		if err := a.SetApps(&c.apps); !c.ok(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Errors change nothing; "all" keeps the selection for later.
	if err := a.SetApps(&Apps{Mode: AppsAll, Packages: []string{"org.example.a", "com.example.Some_App2"}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := a.Apps(); s.Mode != AppsAll || len(s.Packages) != 2 {
		t.Fatalf("all with packages: %+v", s)
	}

	// A damaged file: an error (the platform sends every app through the
	// VPN), and a save replaces it.
	if err := os.WriteFile(filepath.Join(dir, AppsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apps(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("damaged: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, AppsFile), []byte(`{"version":1,"mode":"only","packages":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apps(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("invalid stored setting: %v", err)
	}
	if err := a.SetApps(&Apps{Mode: AppsOnly, Packages: []string{"org.example.a"}}); err != nil {
		t.Fatal(err)
	}
	if s, err := a.Apps(); err != nil || s.Mode != AppsOnly {
		t.Fatalf("after a save over the damage: %+v %v", s, err)
	}
}

func longSegment(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}
