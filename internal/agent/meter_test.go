package agent

import (
	"testing"
	"time"

	"kvn/internal/xray"
)

func TestMeter(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	m := newMeter(nil, 0)
	tr := func(up, down uint64) map[string]xray.Traffic {
		return map[string]xray.Traffic{"d": {Up: up, Down: down}}
	}
	check := func(got map[string]xray.Traffic, up, down uint64) {
		t.Helper()
		if g := got["d"]; g.Up != up || g.Down != down {
			t.Fatalf("delta = %+v, want %d/%d", g, up, down)
		}
	}
	// First sample from a fresh xray counts everything.
	check(m.observe(tr(10, 20), 5, t0), 10, 20)
	check(m.observe(tr(15, 30), 15, t0.Add(10*time.Second)), 5, 10)
	// Restart detected by uptime even though counters grew past the baseline.
	check(m.observe(tr(100, 200), 8, t0.Add(30*time.Second)), 100, 200)
	// Counter decrease without an uptime hint is treated as a reset.
	check(m.observe(tr(1, 1), 18, t0.Add(40*time.Second)), 1, 1)

	// Across an agent restart: same instance by wall clock -> continue.
	m2 := newMeter(m.baselines, m.startWall)
	check(m2.observe(tr(3, 4), 78, t0.Add(100*time.Second)), 2, 3)
	// A small clock adjustment while the agent was down is tolerated.
	m3 := newMeter(m2.baselines, m2.startWall)
	check(m3.observe(tr(3, 5), 88, t0.Add(110*time.Second+10*time.Second)), 0, 1)
	// Agent restart after xray restarted too: start time moved a lot.
	m4 := newMeter(m3.baselines, m3.startWall)
	check(m4.observe(tr(50, 60), 10, t0.Add(time.Hour)), 50, 60)

	// An explicit restart notice zeroes baselines.
	m4.restarted()
	check(m4.observe(tr(1, 2), 1, t0.Add(time.Hour+5*time.Second)), 1, 2)

	if !sameInstance(100, 100, 0) || !sameInstance(100, 101, time.Second) || sameInstance(100, 0, time.Second) {
		t.Fatal("sameInstance")
	}
}
