package agent

import (
	"time"

	"kvn/internal/store"
	"kvn/internal/xray"
)

// meter turns xray's cumulative per-user counters into increments.
//
// xray counters restart from zero when xray restarts. The meter keeps the
// last seen value of every counter (the baseline) and detects a new xray
// instance from its uptime: within one agent run by comparing against the
// monotonic clock, across agent restarts by the persisted wall-clock start
// time. A counter that goes down is also treated as restarted. Baselines
// are persisted in the same transaction as the counters they produced, so
// a crash at any point neither loses nor double counts traffic already
// seen; traffic between the last poll and an xray crash is lost.
type meter struct {
	baselines map[string]store.Baseline
	// startWall is the persisted wall-clock start time of the xray
	// instance the baselines belong to (unix seconds, 0 if unknown).
	startWall int64
	// lastUptime and lastMono are valid when haveMono is set (after the
	// first successful sample in this run).
	lastUptime int64
	lastMono   time.Time
	haveMono   bool
}

const (
	monoTolerance = 3  // seconds
	wallTolerance = 30 // seconds; absorbs clock adjustments across agent restarts
)

func newMeter(baselines map[string]store.Baseline, startWall int64) *meter {
	if baselines == nil {
		baselines = map[string]store.Baseline{}
	}
	return &meter{baselines: baselines, startWall: startWall}
}

// restarted tells the meter that xray was just restarted (after a flush
// poll), so the next sample starts from zero whatever its uptime says.
func (m *meter) restarted() {
	m.baselines = map[string]store.Baseline{}
	m.haveMono = false
	m.startWall = 0
}

// sameInstance reports whether two uptime readings taken around one stats
// query belong to the same xray process.
func sameInstance(before, after int64, elapsed time.Duration) bool {
	return after+monoTolerance >= before+int64(elapsed/time.Second)
}

// observe folds in a stats sample taken at now from an xray instance with
// the given uptime and returns per-user increments since the last sample.
func (m *meter) observe(sample map[string]xray.Traffic, uptime int64, now time.Time) map[string]xray.Traffic {
	newInstance := false
	switch {
	case m.haveMono:
		elapsed := now.Sub(m.lastMono)
		newInstance = uptime+monoTolerance < m.lastUptime+int64(elapsed/time.Second)
	case m.startWall != 0:
		d := now.Unix() - uptime - m.startWall
		newInstance = d > wallTolerance || d < -wallTolerance
	default:
		// No history: whatever baselines exist (none, normally) belong to
		// an unknown instance and cannot be trusted.
		newInstance = true
	}
	if newInstance {
		m.baselines = map[string]store.Baseline{}
		m.startWall = now.Unix() - uptime
	}
	m.lastUptime, m.lastMono, m.haveMono = uptime, now, true

	deltas := map[string]xray.Traffic{}
	for email, cur := range sample {
		b := m.baselines[email]
		var d xray.Traffic
		if cur.Up < b.Up || cur.Down < b.Down {
			d = cur // counter was recreated
		} else {
			d = xray.Traffic{Up: cur.Up - b.Up, Down: cur.Down - b.Down}
		}
		m.baselines[email] = store.Baseline{Up: cur.Up, Down: cur.Down}
		if d.Up != 0 || d.Down != 0 {
			deltas[email] = d
		}
	}
	return deltas
}
