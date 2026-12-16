package vpnhost

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kvn/core/engine"
	"kvn/core/profile"
)

// Switching tests: a real engine in proxy mode (it starts without
// reaching its server), with fake link probes and candidate checks keyed
// by the server the engine runs, and shortened timings.

var testSwitch = switchTimings{dwell: 400 * time.Millisecond, max: 3, window: 5 * time.Second,
	hold: 600 * time.Millisecond, probeTimeout: 200 * time.Millisecond}

// fakeNet says, per server ID, what the link probe through the running
// engine finds and whether a candidate check answers.
type fakeNet struct {
	mu     sync.Mutex
	link   map[string]ProbeResult // missing: ProbeUp
	answer map[string]bool        // candidate checks
	probes atomic.Int32
	checks atomic.Int32
}

func newFakeNet() *fakeNet {
	return &fakeNet{link: map[string]ProbeResult{}, answer: map[string]bool{}}
}

func (f *fakeNet) set(id string, link ProbeResult, answers bool) {
	f.mu.Lock()
	f.link[id], f.answer[id] = link, answers
	f.mu.Unlock()
}

func (f *fakeNet) prober(_ context.Context, e *engine.Engine) ProbeResult {
	f.probes.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.link[e.Server()]
}

func (f *fakeNet) candidate(ctx context.Context, profileJSON string) (time.Duration, error) {
	f.checks.Add(1)
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil || len(p.Servers) != 1 {
		return 0, fmt.Errorf("candidate profile: %v", err)
	}
	f.mu.Lock()
	ok := f.answer[p.Servers[0].ID]
	f.mu.Unlock()
	if !ok {
		<-ctx.Done() // a silent node: the check times out
		return 0, ctx.Err()
	}
	return 7 * time.Millisecond, nil
}

// events records the host's events.
type events struct {
	mu  sync.Mutex
	all []struct {
		typ  string
		data map[string]any
	}
}

func (e *events) emit(typ string, data any) {
	b, _ := json.Marshal(data)
	var m map[string]any
	json.Unmarshal(b, &m)
	e.mu.Lock()
	e.all = append(e.all, struct {
		typ  string
		data map[string]any
	}{typ, m})
	e.mu.Unlock()
}

func (e *events) of(typ string) []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []map[string]any
	for _, x := range e.all {
		if x.typ == typ {
			out = append(out, x.data)
		}
	}
	return out
}

// links are the vpn.link states so far.
func (e *events) links() []string {
	var out []string
	for _, d := range e.of("vpn.link") {
		out = append(out, d["state"].(string))
	}
	return out
}

func testProfile(t *testing.T, ids ...string) string {
	t.Helper()
	p := &profile.Profile{Version: profile.Version, Name: "test"}
	for i, id := range ids {
		p.Servers = append(p.Servers, profile.Server{ID: "vless:" + id, Name: "srv-" + id, Protocol: profile.ProtocolVLESS,
			VLESS: &profile.VLESS{Address: "127.0.0.1", Port: 1 + i, UUID: "6f1c0e4a-1b2c-4d3e-8f40-5a6b7c8d9e0f",
				Flow: profile.FlowVision, SNI: "example.com", Fingerprint: "chrome", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2"}})
	}
	b, err := p.JSON()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type harness struct {
	t   *testing.T
	h   *Host
	net *fakeNet
	ev  *events
}

func newHarness(t *testing.T) *harness {
	ev := &events{}
	h := New(ev.emit)
	f := newFakeNet()
	h.timings, h.sw, h.candidate = testTimings, testSwitch, f.candidate
	h.SetProber(f.prober)
	t.Cleanup(func() { h.Stop() })
	return &harness{t: t, h: h, net: f, ev: ev}
}

func (x *harness) start(profileJSON string, server *string) *Status {
	x.t.Helper()
	st, err := x.h.Start(StartRequest{Mode: "proxy", SocksListen: freePort(x.t), StatsIntervalSec: -1, Server: server},
		profileJSON, SourceEnrolled)
	if err != nil {
		x.t.Fatal(err)
	}
	return st
}

func (x *harness) current() string { return x.h.Status().Server.ID }

// waitServer waits until the engine runs server id.
func (x *harness) waitServer(id string, within time.Duration) {
	x.t.Helper()
	deadline := time.Now().Add(within)
	for x.current() != id || x.h.eng.Server() != id {
		if time.Now().After(deadline) {
			x.t.Fatalf("server %s, want %s (events: %v)", x.current(), id, x.ev.of("vpn.server"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (x *harness) waitLink(want string, within time.Duration) {
	x.t.Helper()
	deadline := time.Now().Add(within)
	for x.h.Status().Link != want {
		if time.Now().After(deadline) {
			x.t.Fatalf("link %q, want %q (links %v)", x.h.Status().Link, want, x.ev.links())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stays checks that the engine keeps running server id for d.
func (x *harness) stays(id string, d time.Duration) {
	x.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if c := x.current(); c != id {
			x.t.Fatalf("moved to %s, want to stay on %s (events: %v)", c, id, x.ev.of("vpn.server"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (x *harness) suspect() {
	if m := x.h.mon.Load(); m != nil {
		m.onLink(false)
	}
}

func (x *harness) reasons() []string {
	var out []string
	for _, d := range x.ev.of("vpn.server") {
		out = append(out, fmt.Sprint(d["reason"], ":", d["id"]))
	}
	return out
}

func TestFailoverOnlyOnConfirmedDown(t *testing.T) {
	x := newHarness(t)
	for _, id := range []string{"vless:a", "vless:b", "vless:c"} {
		x.net.set(id, ProbeUp, true)
	}
	st := x.start(testProfile(t, "a", "b", "c"), nil)
	if st.Server == nil || st.Server.ID != "vless:a" || st.Server.Pinned || st.Server.Reason != ReasonStart || st.Server.Name != "srv-a" {
		t.Fatalf("start: %+v", st.Server)
	}
	x.waitLink(LinkUp, time.Second)
	// A suspicion the probe disproves: no switch, no candidate checks.
	x.suspect()
	x.stays("vless:a", 300*time.Millisecond)
	if n := x.net.checks.Load(); n != 0 {
		t.Fatalf("%d candidate checks without a confirmed down", n)
	}
	// Confirmed down: the first other server that answers takes over,
	// and "down" is never said (a candidate answered).
	x.net.set("vless:a", ProbeDown, false)
	x.net.set("vless:c", ProbeUp, false)
	x.suspect()
	x.waitServer("vless:b", 2*time.Second)
	x.waitLink(LinkUp, time.Second)
	for _, l := range x.ev.links() {
		if l == LinkDown {
			t.Fatalf("down reported although another server answered: %v", x.ev.links())
		}
	}
	si := x.h.Status().Server
	if si.Reason != ReasonFailover || si.FromID != "vless:a" || si.FromName != "srv-a" || si.Name != "srv-b" {
		t.Fatalf("after failover: %+v", si)
	}
	evs := x.ev.of("vpn.server")
	if last := evs[len(evs)-1]; last["reason"] != ReasonFailover || last["from_name"] != "srv-a" || last["id"] != "vless:b" {
		t.Fatalf("vpn.server event: %v", last)
	}
	// The engine's stop and start were not reported as VPN states.
	for _, s := range x.ev.of("vpn.state") {
		if s["state"] != "starting" && s["state"] != "running" {
			t.Fatalf("vpn.state during the switch: %v", x.ev.of("vpn.state"))
		}
	}
	if n := len(x.ev.of("vpn.state")); n != 2 {
		t.Fatalf("vpn.state events: %v", x.ev.of("vpn.state"))
	}
}

func TestFailoverDwellAndNoReturn(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeUp, true)
	x.net.set("vless:c", ProbeDown, false)
	x.start(testProfile(t, "a", "b", "c"), nil)
	x.waitLink(LinkUp, time.Second)
	x.net.set("vless:a", ProbeDown, false)
	x.suspect()
	x.waitServer("vless:b", 2*time.Second)
	switched := time.Now()
	// A comes back; B keeps working: no return to A.
	x.net.set("vless:a", ProbeUp, true)
	x.h.SetForeground(true) // probes every 100 ms
	x.stays("vless:b", 600*time.Millisecond)

	// B fails right away: the dwell holds the next switch, then the
	// monitor re-checks by itself and moves on.
	x.net.set("vless:b", ProbeDown, false)
	x.suspect()
	x.waitServer("vless:a", 3*time.Second)
	if d := time.Since(switched); d < testSwitch.dwell {
		t.Fatalf("second switch %s after the first, dwell %s", d, testSwitch.dwell)
	}
	if got := x.reasons(); len(got) != 3 {
		t.Fatalf("switches: %v", got)
	}
}

func TestFailoverLimit(t *testing.T) {
	x := newHarness(t)
	ids := []string{"vless:a", "vless:b", "vless:c"}
	for _, id := range ids {
		x.net.set(id, ProbeUp, true)
	}
	x.start(testProfile(t, "a", "b", "c"), nil)
	x.waitLink(LinkUp, time.Second)
	// Each server fails in turn after the dwell: three switches.
	cur := 0
	for range testSwitch.max {
		next := (cur + 1) % 3
		time.Sleep(testSwitch.dwell)
		x.net.set(ids[cur], ProbeDown, false)
		x.net.set(ids[next], ProbeUp, true)
		x.net.set(ids[(next+1)%3], ProbeUp, false)
		x.suspect()
		x.waitServer(ids[next], 3*time.Second)
		x.waitLink(LinkUp, time.Second)
		x.net.set(ids[cur], ProbeUp, true)
		cur = next
	}
	// The fourth is not allowed: down, staying.
	time.Sleep(testSwitch.dwell)
	x.net.set(ids[cur], ProbeDown, false)
	x.suspect()
	x.waitLink(LinkDown, 2*time.Second)
	x.stays(ids[cur], time.Second)
	// A user action lifts the limit (automatic again: the link is down,
	// so it checks now and moves on).
	x.net.set(ids[(cur+1)%3], ProbeUp, true)
	x.net.set(ids[(cur+2)%3], ProbeUp, false)
	if _, err := x.h.Select(""); err != nil {
		t.Fatal(err)
	}
	x.waitServer(ids[(cur+1)%3], 3*time.Second)
	if got := x.reasons(); len(got) != 1+testSwitch.max+2 { // start, 3 failovers, user (select), failover
		t.Fatalf("events: %v", got)
	}
}

func TestFailoverLimitLiftedByHold(t *testing.T) {
	x := newHarness(t)
	ids := []string{"vless:a", "vless:b"}
	x.net.set(ids[0], ProbeUp, true)
	x.net.set(ids[1], ProbeUp, true)
	x.h.sw.max = 1
	x.start(testProfile(t, "a", "b"), nil)
	x.waitLink(LinkUp, time.Second)
	x.net.set(ids[0], ProbeDown, true)
	x.suspect()
	x.waitServer(ids[1], 2*time.Second)
	x.waitLink(LinkUp, time.Second)
	// The link holds on B longer than the hold time: B may be left again.
	time.Sleep(testSwitch.dwell + testSwitch.hold)
	x.net.set(ids[0], ProbeUp, true)
	x.net.set(ids[1], ProbeDown, false)
	x.suspect()
	x.waitServer(ids[0], 2*time.Second)
	// But not right after: the link on A did not hold (one switch is the
	// limit here, and the dwell has passed).
	time.Sleep(testSwitch.dwell)
	x.net.set(ids[1], ProbeUp, true)
	x.net.set(ids[0], ProbeDown, false)
	x.suspect()
	x.waitLink(LinkDown, 2*time.Second)
	x.stays(ids[0], 500*time.Millisecond)
}

func TestPinnedServerNeverLeft(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeUp, true)
	pin := "vless:b"
	st := x.start(testProfile(t, "a", "b"), &pin)
	if st.Server.ID != pin || !st.Server.Pinned {
		t.Fatalf("pinned start: %+v", st.Server)
	}
	if p, _ := x.h.pins.Pinned(); p != pin {
		t.Fatalf("pin not stored: %q", p)
	}
	x.waitLink(LinkUp, time.Second)
	x.net.set(pin, ProbeDown, false)
	x.suspect()
	x.waitLink(LinkDown, 2*time.Second)
	x.stays(pin, 500*time.Millisecond)
	if n := x.net.checks.Load(); n != 0 {
		t.Fatalf("%d candidate checks while pinned", n)
	}
	// Automatic: the link is down, so it moves now.
	st, err := x.h.Select("")
	if err != nil || st.Server.Pinned {
		t.Fatalf("select automatic: %v %+v", err, st)
	}
	x.waitServer("vless:a", 2*time.Second)
	// Pin another server while running: switched at once.
	st, err = x.h.Select("vless:b")
	if err != nil || st.Server.ID != "vless:b" || !st.Server.Pinned || st.Server.Reason != ReasonUser {
		t.Fatalf("select b: %v %+v", err, st.Server)
	}
	if _, err := x.h.Select("vless:zz"); codeOf(err) != "bad_request" {
		t.Fatalf("select of an unknown server: %v", err)
	}
	// The stored pin is used by the next start.
	x.h.Stop()
	if st := x.start(testProfile(t, "a", "b"), nil); st.Server.ID != "vless:b" || !st.Server.Pinned {
		t.Fatalf("restart with the stored pin: %+v", st.Server)
	}
	// A stored pin that left the profile: automatic, cleared.
	x.h.Stop()
	if st := x.start(testProfile(t, "a", "c"), nil); st.Server.ID != "vless:a" || st.Server.Pinned {
		t.Fatalf("start with a pin not in the profile: %+v", st.Server)
	}
	if p, _ := x.h.pins.Pinned(); p != "" {
		t.Fatalf("stale pin kept: %q", p)
	}
}

func TestAccessLostDoesNotSwitch(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeAccessLost, true)
	x.net.set("vless:b", ProbeUp, true)
	x.start(testProfile(t, "a", "b"), nil)
	x.waitLink(LinkDown, time.Second)
	x.stays("vless:a", 400*time.Millisecond)
	if n := x.net.checks.Load(); n != 0 {
		t.Fatalf("%d candidate checks after access was lost", n)
	}
}

func TestNobodyAnswers(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeDown, false)
	x.net.set("vless:c", ProbeDown, false)
	x.start(testProfile(t, "a", "b", "c"), nil)
	x.waitLink(LinkUp, time.Second)
	x.net.set("vless:a", ProbeDown, false)
	x.h.SetForeground(true)
	x.suspect()
	x.waitLink(LinkDown, 2*time.Second)
	// The others are checked again on the monitor's schedule.
	n := x.net.checks.Load()
	x.stays("vless:a", 700*time.Millisecond)
	if more := x.net.checks.Load() - n; more < 2 {
		t.Fatalf("%d candidate checks while down", more)
	}
	r, err := x.h.Servers(context.Background(), false)
	if err != nil || len(r.Servers) != 3 || r.Servers[1].State != CandidateDown || !r.Servers[0].Current {
		t.Fatalf("servers while nobody answers: %v %+v", err, r)
	}
	// One comes back: taken at the next re-check.
	x.net.set("vless:c", ProbeUp, true)
	x.waitServer("vless:c", 2*time.Second)
}

func TestProfileDropsCurrentServer(t *testing.T) {
	x := newHarness(t)
	for _, id := range []string{"vless:a", "vless:b", "vless:c"} {
		x.net.set(id, ProbeUp, true)
	}
	x.net.set("vless:b", ProbeUp, false)
	pin := "vless:a"
	x.start(testProfile(t, "a", "b", "c"), &pin)
	x.waitLink(LinkUp, time.Second)
	// New servers only: nothing happens.
	if err := x.h.UpdateProfile(testProfile(t, "a", "b", "c", "d")); err != nil {
		t.Fatal(err)
	}
	x.stays("vless:a", 200*time.Millisecond)
	// The current (pinned) server left the profile: at once to one that
	// answers; the pin ends.
	if err := x.h.UpdateProfile(testProfile(t, "b", "c", "d")); err != nil {
		t.Fatal(err)
	}
	x.waitServer("vless:c", 2*time.Second)
	si := x.h.Status().Server
	if si.Reason != ReasonProfile || si.Pinned || si.FromID != "vless:a" {
		t.Fatalf("after the profile change: %+v", si)
	}
	if p, _ := x.h.pins.Pinned(); p != "" {
		t.Fatalf("pin of a removed server kept: %q", p)
	}
	// The current server's settings change: the engine restarts with them.
	before := len(x.ev.of("vpn.server"))
	p, _ := profile.Parse([]byte(testProfile(t, "b", "c", "d")))
	p.Servers[1].VLESS.Port = 4242
	pj, _ := p.JSON()
	if err := x.h.UpdateProfile(string(pj)); err != nil {
		t.Fatal(err)
	}
	if len(x.ev.of("vpn.server")) != before+1 || x.h.Status().Server.ID != "vless:c" {
		t.Fatalf("settings change: %v", x.reasons())
	}
}

func TestServersList(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeUp, false)
	// Stopped: the profile vpn.start would use.
	pj := testProfile(t, "a", "b")
	x.h.profileFn = func(*StartRequest) (string, string, error) { return pj, SourceEnrolled, nil }
	r, err := x.h.Servers(context.Background(), false)
	if err != nil || len(r.Servers) != 2 || r.Servers[0].State != CandidateUnknown || r.Servers[0].Current || r.Pinned != "" {
		t.Fatalf("servers while stopped: %v %+v", err, r)
	}
	r, err = x.h.Servers(context.Background(), true)
	if err != nil || r.Servers[0].State != CandidateUp || r.Servers[0].LatencyMs != 7 || r.Servers[1].State != CandidateDown ||
		r.Servers[0].CheckedAt == nil || r.Servers[0].Name != "srv-a" {
		t.Fatalf("servers checked: %v %+v", err, r)
	}
	if _, err := x.h.Select("vless:b"); err != nil {
		t.Fatal(err)
	}
	if _, err := x.h.Select("vless:x"); codeOf(err) != "bad_request" {
		t.Fatalf("select of an unknown server while stopped: %v", err)
	}
	x.start(pj, nil)
	r, _ = x.h.Servers(context.Background(), false)
	if r.Pinned != "vless:b" || !r.Servers[1].Current || r.Servers[0].Current {
		t.Fatalf("servers while running pinned: %+v", r)
	}
	// Without a profile (the extension before vpn.start): empty.
	x.h.Stop()
	x.h.profileFn = RequestProfile
	if r, err := x.h.Servers(context.Background(), true); err != nil || len(r.Servers) != 0 {
		t.Fatalf("servers without a profile: %v %+v", err, r)
	}
}

func TestSequentialCandidates(t *testing.T) {
	x := newHarness(t)
	x.h.SetSequentialProbes(true)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeDown, false)
	x.net.set("vless:c", ProbeUp, true)
	x.start(testProfile(t, "a", "b", "c"), nil)
	x.waitLink(LinkUp, time.Second)
	x.net.set("vless:a", ProbeDown, false)
	x.suspect()
	// b is silent for the whole check timeout, then c answers.
	x.waitServer("vless:c", 2*time.Second)
	if n := x.net.checks.Load(); n != 2 {
		t.Fatalf("%d checks, want b then c", n)
	}
}

func TestRequestProfileUpdate(t *testing.T) {
	x := newHarness(t)
	x.h.SetRequestProber(x.net.prober)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeUp, true)
	if _, err := x.h.Start(StartRequest{Mode: "proxy", SocksListen: freePort(t), StatsIntervalSec: -1, Prefer: "vless:b"},
		testProfile(t, "a", "b"), SourceRequest); err != nil {
		t.Fatal(err)
	}
	if x.current() != "vless:b" {
		t.Fatalf("prefer: started on %s", x.current())
	}
	x.waitLink(LinkUp, time.Second)
	if err := x.h.UpdateRequestProfile(testProfile(t, "a")); err != nil {
		t.Fatal(err)
	}
	x.waitServer("vless:a", 2*time.Second)
	x.h.Stop()
	x.start(testProfile(t, "a"), nil)
	if err := x.h.UpdateRequestProfile(testProfile(t, "a")); codeOf(err) != "bad_request" {
		t.Fatalf("vpn.update of the enrolled profile: %v", err)
	}
	if _, err := x.h.Start(StartRequest{Mode: "proxy", SocksListen: freePort(t), Server: new(string)}, testProfile(t, "a"), SourceEnrolled); codeOf(err) != CodeRunning {
		t.Fatalf("second start: %v", err)
	}
	bad := "vless:q"
	x.h.Stop()
	if _, err := x.h.Start(StartRequest{Mode: "proxy", SocksListen: freePort(t), Server: &bad}, testProfile(t, "a"), SourceEnrolled); codeOf(err) != "bad_request" {
		t.Fatalf("start with an unknown server: %v", err)
	}
}
