package vpnhost

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testTimings = timings{
	suspectMin: 50 * time.Millisecond, suspectMax: 400 * time.Millisecond,
	retryMin: 50 * time.Millisecond, retryMax: 200 * time.Millisecond,
	foreground: 100 * time.Millisecond, background: time.Hour,
	probeTimeout: time.Second,
}

type fakeProber struct {
	mu     sync.Mutex
	result ProbeResult
	calls  atomic.Int32
}

func (f *fakeProber) set(r ProbeResult) {
	f.mu.Lock()
	f.result = r
	f.mu.Unlock()
}

func (f *fakeProber) probe(context.Context) ProbeResult {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.result
}

type states struct {
	mu  sync.Mutex
	all []string
	ch  chan string
}

func newStates() *states { return &states{ch: make(chan string, 100)} }

func (s *states) emit(st string) {
	s.mu.Lock()
	s.all = append(s.all, st)
	s.mu.Unlock()
	s.ch <- st
}

func (s *states) wait(t *testing.T, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case st := <-s.ch:
			if st == want {
				return
			}
		case <-deadline:
			s.mu.Lock()
			defer s.mu.Unlock()
			t.Fatalf("no %q state; got %v", want, s.all)
		}
	}
}

func TestMonitorUpDownAndBack(t *testing.T) {
	p := &fakeProber{}
	st := newStates()
	var answer atomic.Int64
	answer.Store(time.Now().UnixMilli())
	m := newMonitor(testTimings, false, p.probe, func() time.Time { return time.UnixMilli(answer.Load()) }, st.emit, nil)
	defer m.close()
	st.wait(t, LinkChecking)
	st.wait(t, LinkUp) // the probe at the start

	// The engine sees failing connections; the probe confirms: down.
	p.set(ProbeDown)
	m.onLink(false)
	st.wait(t, LinkChecking)
	st.wait(t, LinkDown)
	// Retries back off while the server stays silent.
	before := p.calls.Load()
	time.Sleep(400 * time.Millisecond)
	retries := p.calls.Load() - before
	if retries < 2 || retries > 5 {
		t.Fatalf("%d retries in 400 ms with backoff 50..200 ms", retries)
	}
	if got := m.linkState(); got != LinkDown {
		t.Fatalf("state %s", got)
	}

	// Answers through the tunnel bring the link back without a probe.
	calls := p.calls.Load()
	m.onLink(true)
	st.wait(t, LinkUp)
	if p.calls.Load() > calls+1 {
		t.Fatalf("probes after answers came back: %d", p.calls.Load()-calls)
	}
}

func TestMonitorSuspicionBackoff(t *testing.T) {
	p := &fakeProber{}
	st := newStates()
	m := newMonitor(testTimings, false, p.probe, time.Now, st.emit, nil)
	defer m.close()
	st.wait(t, LinkUp)
	// The engine keeps saying "failing" but probes find the server fine
	// (e.g. one dead destination): probes get rarer.
	m.onLink(false)
	time.Sleep(time.Second)
	n := p.calls.Load()
	// Start probe, then suspicions at ~50, +100, +200, +400 ms.
	if n < 3 || n > 6 {
		t.Fatalf("%d probes in 1 s of false alarms", n)
	}
	if m.linkState() != LinkUp {
		t.Fatalf("state %s", m.linkState())
	}
}

func TestMonitorAccessLost(t *testing.T) {
	p := &fakeProber{}
	p.set(ProbeAccessLost)
	st := newStates()
	m := newMonitor(testTimings, true, p.probe, time.Now, st.emit, nil)
	defer m.close()
	st.wait(t, LinkDown)
	time.Sleep(300 * time.Millisecond)
	if n := p.calls.Load(); n != 1 {
		t.Fatalf("%d probes after access was lost", n)
	}
	// check does not hang once the monitor is done.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.check(ctx)
	if ctx.Err() != nil {
		t.Fatal("check waited for a finished monitor")
	}
}

func TestMonitorForegroundAndCheck(t *testing.T) {
	p := &fakeProber{}
	st := newStates()
	var answer atomic.Int64
	m := newMonitor(testTimings, false, p.probe, func() time.Time { return time.UnixMilli(answer.Load()) }, st.emit, nil)
	defer m.close()
	st.wait(t, LinkUp)
	// Background: nothing for a long time.
	time.Sleep(250 * time.Millisecond)
	if n := p.calls.Load(); n != 1 {
		t.Fatalf("%d probes in the background", n)
	}
	// Foreground: every 100 ms.
	m.setForeground(true)
	time.Sleep(450 * time.Millisecond)
	n := p.calls.Load()
	if n < 4 || n > 7 {
		t.Fatalf("%d probes in 450 ms of foreground", n)
	}
	// Traffic that gets answers stands in for probes.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				answer.Store(time.Now().UnixMilli())
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	n = p.calls.Load()
	time.Sleep(400 * time.Millisecond)
	close(stop)
	if d := p.calls.Load() - n; d > 1 {
		t.Fatalf("%d probes while traffic got answers", d)
	}
	// vpn.check probes at once and waits for the result.
	p.set(ProbeDown)
	n = p.calls.Load()
	m.check(context.Background())
	if p.calls.Load() == n || m.linkState() != LinkDown {
		t.Fatalf("check: %d probes, state %s", p.calls.Load()-n, m.linkState())
	}
}
