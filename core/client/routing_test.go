package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"kvn/core/routing"
)

func TestRoutingStorage(t *testing.T) {
	dir := t.TempDir()
	c, err := New(filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Routing()
	if err != nil || s.Mode != routing.ModeNetwork || len(s.Rules) != 0 {
		t.Fatalf("defaults: %+v %v", s, err)
	}
	p, err := routing.Parse("example.ru\n198.51.100.0/24\n", routing.FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.SaveList("example.ru\n198.51.100.0/24\n", p)
	if err != nil || !routing.ValidFileID(id) {
		t.Fatalf("save list: %q %v", id, err)
	}
	if l, err := c.List(id); err != nil || len(l.Domains) != 1 || len(l.CIDRs) != 1 {
		t.Fatalf("list: %+v %v", l, err)
	}
	if _, err := c.List("../a/" + RoutingFile); !errors.Is(err, routing.ErrFileMissing) {
		t.Fatalf("bad list id: %v", err)
	}
	set := &routing.Settings{Mode: routing.ModeExcept, Lists: []routing.List{{ID: "l", File: id, Action: "direct", Enabled: true}}}
	if err := c.SetRouting(set); err != nil {
		t.Fatal(err)
	}
	comp, err := c.CompiledRouting()
	if err != nil || len(comp.Routing.Rules) != 1 || !comp.Lists[0].Active {
		t.Fatalf("compiled: %+v %v", comp, err)
	}
	c.mu.Lock()
	r := c.engineRoutingLocked(nil)
	c.mu.Unlock()
	if !r.Split() {
		t.Fatal("engine routing without rules")
	}
	// A damaged file: an error for the screen, no rules for the engine
	// (everything through the tunnel).
	if err := os.WriteFile(filepath.Join(c.dir, RoutingFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Routing(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("damaged settings: %v", err)
	}
	c.mu.Lock()
	r = c.engineRoutingLocked(nil)
	c.mu.Unlock()
	if r.Split() {
		t.Fatalf("engine routing from damaged settings: %+v", r)
	}
}
