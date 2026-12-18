package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"kvn/core/internal/xraytest"
	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/presets"
)

// The engine's heap with the real presets (docs/M5.md, 9): ru-direct and
// ru-blocked from the snapshots built into the app, ru-blocked-full and
// ru-direct-ip from the files core/cmd/presets -full writes (make presets:
// build/presets/<id>.txt, or the directory $KVN_PRESET_DIR); without them
// those cases are skipped. No network.
func TestPresetMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	dir := os.Getenv("KVN_PRESET_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "build", "presets")
	}
	downloaded := map[string]*routing.Content{}
	for _, id := range []string{presets.RuBlockedFull, presets.RuDirectIP} {
		if b, err := os.ReadFile(filepath.Join(dir, id+".txt")); err == nil {
			s, err := presets.ParseSnapshot(string(b))
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			downloaded[id] = &s.Content
		}
	}
	content := func(l routing.List) (*routing.Content, error) {
		if s := presets.Get(l.Preset).Snapshot(); s != nil {
			return &s.Content, nil
		}
		if c := downloaded[l.Preset]; c != nil {
			return c, nil
		}
		return nil, routing.ErrFileMissing
	}
	list := func(id string) routing.List {
		return routing.List{ID: id, Preset: id, Action: presets.Get(id).Action, Enabled: true}
	}
	srv := xraytest.Start(t)
	base, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		mode  string
		lists []string
		max   int64 // MB of heap while running, at most
	}{
		{"except: ru-blocked + ru-direct", routing.ModeExcept, []string{presets.RuBlocked, presets.RuDirect}, 4},
		{"only: ru-blocked", routing.ModeOnly, []string{presets.RuBlocked}, 4},
		{"except: ru-blocked + ru-direct + ru-direct-ip", routing.ModeExcept, []string{presets.RuBlocked, presets.RuDirect, presets.RuDirectIP}, 15},
		{"only: ru-blocked + ru-blocked-full", routing.ModeOnly, []string{presets.RuBlocked, presets.RuBlockedFull}, 60},
		{"except: all four", routing.ModeExcept, []string{presets.RuBlocked, presets.RuBlockedFull, presets.RuDirect, presets.RuDirectIP}, 70},
	} {
		missing := ""
		for _, id := range c.lists {
			if presets.Get(id).Snapshot() == nil && downloaded[id] == nil {
				missing = id
			}
		}
		if missing != "" {
			t.Logf("%s: skipped (no %s in %s; make presets)", c.name, missing, dir)
			continue
		}
		s := &routing.Settings{Mode: c.mode}
		for _, id := range c.lists {
			s.Lists = append(s.Lists, list(id))
		}
		comp := routing.Compile(s, nil, content)
		for _, st := range comp.Lists {
			if !st.Active {
				t.Fatalf("%s: %+v", c.name, st)
			}
		}
		p := *base
		p.Routing = comp.Routing
		b, err := p.JSON()
		if err != nil {
			t.Fatal(err)
		}
		pj := string(b)
		b, comp = nil, nil
		before := heapAfterGC()
		e := New(nil)
		// The peak while starting, sampled (parsing the profile and the
		// config costs more than the running rules).
		var peak atomic.Uint64
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			var m runtime.MemStats
			for {
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Millisecond):
				}
			}
		}()
		start := time.Now()
		if err := e.Start(pj, &Options{Mode: ModeProxy, SocksListen: freePort(t)}); err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		close(stop)
		<-done
		running := heapAfterGC()
		e.Stop()
		after := heapAfterGC()
		mb := func(n int64) float64 { return float64(n) / (1 << 20) }
		t.Logf("%s: totals %+v; heap +%.1f MB running, peak +%.1f MB while starting (profile JSON %d KB), start %s; after Stop %+.1f MB",
			c.name, p.Routing.Counts(), mb(running-before), mb(int64(peak.Load())-before), len(pj)>>10, took.Round(time.Millisecond), mb(after-before))
		// docs/M5.md 9 and 17.6-17.7: the snapshots cost a few MB, the
		// full list about 45 MB.
		if running-before > c.max<<20 {
			t.Errorf("%s: %.1f MB, more than expected", c.name, mb(running-before))
		}
		if after-before > 8<<20 {
			t.Errorf("%s: %.1f MB stay after Stop", c.name, mb(after-before))
		}
	}
}
