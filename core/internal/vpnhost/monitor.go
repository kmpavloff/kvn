package vpnhost

import (
	"context"
	"sync"
	"time"

	"kvn/core/engine"
)

// Link states: whether the server answers through the running tunnel
// (vpn.link events, Status.Link).
const (
	// LinkChecking: right after the start, or the engine noticed failing
	// connections and a probe is under way.
	LinkChecking = "checking"
	// LinkUp: the server answered a probe, or connections through the
	// tunnel get answers.
	LinkUp = "up"
	// LinkDown: the tunnel is up but the server does not answer (or says
	// this device has no access; then the platform stops the VPN on the
	// accompanying profile.changed).
	LinkDown = "down"
)

// ProbeResult is what a probe learned.
type ProbeResult int

const (
	// ProbeUp: the server answered through the tunnel.
	ProbeUp ProbeResult = iota
	// ProbeDown: no answer (the server, or the network to it, is down).
	ProbeDown
	// ProbeAccessLost: the server says this device has no access
	// (paused, revoked, quota, expiry). The prober emits profile.changed.
	ProbeAccessLost
)

// Prober asks the server, through the running engine, whether it answers
// and the device still has access. It must give up when ctx ends.
type Prober func(ctx context.Context, eng *engine.Engine) ProbeResult

// timings of the link monitor. Probes cost a request to the server
// through the tunnel (a few kilobytes); the monitor sends one only when
// something suggests the state changed (the engine sees failing
// connections, the VPN just started, vpn.check), when the UI is in the
// foreground, and rarely otherwise. Timers are plain Go timers: they do
// not wake a sleeping device.
type timings struct {
	// suspectMin: a suspicion (failing connections) right after a probe
	// waits this long; each suspicion the probe disproves doubles the
	// wait, up to suspectMax.
	suspectMin, suspectMax time.Duration
	// retryMin: the first re-check after the server stopped answering;
	// it doubles up to retryMax (background) or foreground.
	retryMin, retryMax time.Duration
	// foreground: how often the state is confirmed while the UI is
	// visible (skipped while traffic gets answers anyway).
	foreground time.Duration
	// background: how often an up link is re-checked while nobody looks
	// (it also keeps the profile fresh).
	background time.Duration
	// probeTimeout bounds one probe.
	probeTimeout time.Duration
}

var defaultTimings = timings{
	suspectMin: 5 * time.Second, suspectMax: 10 * time.Minute,
	retryMin: 5 * time.Second, retryMax: 5 * time.Minute,
	foreground: 15 * time.Second, background: 15 * time.Minute,
	probeTimeout: 30 * time.Second,
}

// monitor watches the link of one engine run.
type monitor struct {
	t          timings
	probe      func(ctx context.Context) ProbeResult
	lastAnswer func() time.Time
	emit       func(state string)
	// onDown, if set, is asked before a probe's "no answer" becomes the
	// state (the host tries another server, docs/M3.md 6.3): switched
	// means the run is over (the host restarted the engine and this
	// monitor is closed); retryIn > 0 asks for the next probe no later
	// than that. Runs on the loop goroutine and must give up when ctx
	// ends.
	onDown func(ctx context.Context) (switched bool, retryIn time.Duration)

	ctx    context.Context
	cancel context.CancelFunc
	kick   chan struct{}

	mu       sync.Mutex
	state    string
	failing  bool // the engine's latest report
	answered bool // the engine reported answers since the last step
	fg       bool
	waiters  []chan struct{}

	// Loop goroutine only.
	lastProbe  time.Time
	retry      time.Duration
	suspectGap time.Duration
	retryAt    time.Time // an earlier re-check while down (onDown), if set
}

func newMonitor(t timings, fg bool, probe func(ctx context.Context) ProbeResult, lastAnswer func() time.Time, emit func(string),
	onDown func(ctx context.Context) (bool, time.Duration)) *monitor {
	m := &monitor{t: t, probe: probe, lastAnswer: lastAnswer, emit: emit, onDown: onDown, kick: make(chan struct{}, 1),
		state: LinkChecking, fg: fg, suspectGap: t.suspectMin}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	emit(LinkChecking)
	go m.run()
	return m
}

func (m *monitor) poke() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// onLink takes the engine's link reports.
func (m *monitor) onLink(ok bool) {
	m.mu.Lock()
	m.failing = !ok
	if ok {
		m.answered = true
	}
	m.mu.Unlock()
	m.poke()
}

func (m *monitor) setForeground(fg bool) {
	m.mu.Lock()
	m.fg = fg
	m.mu.Unlock()
	m.poke()
}

func (m *monitor) linkState() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// check runs a probe now (or joins the one under way) and waits for it.
func (m *monitor) check(ctx context.Context) {
	ch := make(chan struct{})
	m.mu.Lock()
	m.waiters = append(m.waiters, ch)
	m.mu.Unlock()
	m.poke()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-m.ctx.Done():
	}
}

func (m *monitor) close() { m.cancel() }

func (m *monitor) setState(s string) {
	m.mu.Lock()
	changed := m.state != s
	m.state = s
	m.mu.Unlock()
	if changed && m.ctx.Err() == nil {
		m.emit(s)
	}
}

func (m *monitor) run() {
	defer m.release()
	m.runProbe(false)
	for m.ctx.Err() == nil {
		timer := time.NewTimer(m.untilNext(time.Now()))
		select {
		case <-m.ctx.Done():
		case <-m.kick:
		case <-timer.C:
		}
		timer.Stop()
		if m.ctx.Err() != nil {
			return
		}
		m.step(time.Now())
	}
}

func (m *monitor) release() {
	m.mu.Lock()
	ws := m.waiters
	m.waiters = nil
	m.mu.Unlock()
	for _, w := range ws {
		close(w)
	}
}

type snapshot struct {
	check, answered, failing, fg bool
	state                        string
}

func (m *monitor) snap(consume bool) snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := snapshot{check: len(m.waiters) > 0, answered: m.answered, failing: m.failing, fg: m.fg, state: m.state}
	if consume {
		m.answered = false
	}
	return s
}

// due is when the next routine probe is due.
func (m *monitor) due(s snapshot) time.Time {
	switch s.state {
	case LinkUp:
		if s.fg {
			base := m.lastProbe
			if a := m.lastAnswer(); a.After(base) {
				base = a // traffic got answers: as good as a probe
			}
			return base.Add(m.t.foreground)
		}
		return m.lastProbe.Add(m.t.background)
	case LinkDown:
		r := m.retry
		if s.fg && r > m.t.foreground {
			r = m.t.foreground
		}
		next := m.lastProbe.Add(r)
		if !m.retryAt.IsZero() && m.retryAt.Before(next) {
			next = m.retryAt
		}
		return next
	}
	return m.lastProbe // checking: a probe is owed
}

func (m *monitor) untilNext(now time.Time) time.Duration {
	s := m.snap(false)
	if s.check || (s.answered && s.state != LinkUp) {
		return 0
	}
	next := m.due(s)
	if s.failing && s.state == LinkUp {
		if t := m.lastProbe.Add(m.suspectGap); t.Before(next) {
			next = t
		}
	}
	if d := next.Sub(now); d > 0 {
		return d
	}
	return 0
}

func (m *monitor) step(now time.Time) {
	s := m.snap(true)
	switch {
	case s.check:
		m.runProbe(false)
	case s.answered && s.state != LinkUp:
		// Connections get answers again: the server is back.
		m.setState(LinkUp)
		m.retry = 0
	case s.failing && s.state == LinkUp && !now.Before(m.lastProbe.Add(m.suspectGap)):
		m.runProbe(true)
	case !now.Before(m.due(s)):
		m.runProbe(false)
	}
}

func (m *monitor) runProbe(suspicion bool) {
	if suspicion {
		m.setState(LinkChecking)
	}
	m.retryAt = time.Time{}
	ctx, cancel := context.WithTimeout(m.ctx, m.t.probeTimeout)
	res := m.probe(ctx)
	cancel()
	m.lastProbe = time.Now()
	if m.ctx.Err() != nil {
		return
	}
	if res == ProbeDown && m.onDown != nil {
		// Confirmed: the server does not answer. The host may move to
		// another one; "down" is said only if it does not.
		switched, retryIn := m.onDown(m.ctx)
		m.lastProbe = time.Now()
		if switched || m.ctx.Err() != nil {
			m.release()
			return
		}
		if retryIn > 0 {
			m.retryAt = m.lastProbe.Add(retryIn)
		}
	}
	switch res {
	case ProbeUp:
		if suspicion {
			m.suspectGap = min(2*m.suspectGap, m.t.suspectMax)
		}
		m.retry = 0
		m.setState(LinkUp)
	case ProbeDown, ProbeAccessLost:
		m.suspectGap = m.t.suspectMin
		limit := m.t.retryMax
		if m.snap(false).fg {
			limit = m.t.foreground
		}
		if m.retry == 0 {
			m.retry = m.t.retryMin
		} else {
			m.retry = min(2*m.retry, limit)
		}
		m.retry = min(m.retry, limit)
		m.setState(LinkDown)
		if res == ProbeAccessLost {
			// The platform stops the VPN; nothing more to watch.
			m.cancel()
		}
	}
	m.release()
}
