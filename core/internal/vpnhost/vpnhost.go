// Package vpnhost runs the VPN engine (kvn/core/engine) behind the JSON
// call interface: vpn.start, vpn.stop, vpn.state, vpn.check, vpn.monitor,
// vpn.select, vpn.servers and vpn.update, with vpn.state, vpn.link,
// vpn.server, vpn.health and vpn.stats events.
//
// The engine runs one server of the profile at a time; the host chooses
// it and moves to another one by restarting the engine with the same
// options (in TUN mode the same descriptor: the engine duplicates it, the
// platform is not involved), see servers.go and docs/M3.md, 6. With a
// Prober it watches whether the server answers through the running tunnel
// (monitor.go) and, in automatic mode, moves to a server that answers when
// the current one stops answering.
//
// Both app-facing surfaces use it: the full core (in the app process, and
// on Android also for the VpnService) and the engine-only surface for the
// Apple Network Extension. It does not import the admin side.
package vpnhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/nodeprobe"
	"kvn/core/profile"
)

// Error codes.
const (
	CodeRunning   = "vpn_running"
	CodeStart     = "vpn_start_failed"
	CodeNoProfile = "no_profile"
)

// Profile sources (Status.Source).
const (
	SourceEnrolled = "enrolled" // the device profile from an accepted invite
	SourceRequest  = "request"  // a profile passed in vpn.start
)

var stateNames = map[int32]string{
	engine.StateStopped: "stopped", engine.StateStarting: "starting", engine.StateRunning: "running",
	engine.StateStopping: "stopping", engine.StateFailed: "failed",
}

var logLevels = map[string]int32{"": engine.LogNone, "none": engine.LogNone, "error": engine.LogError,
	"warning": engine.LogWarning, "info": engine.LogInfo, "debug": engine.LogDebug}

// StartRequest is the vpn.start request.
type StartRequest struct {
	// Mode: "proxy" (default; local SOCKS5/HTTP inbounds) or "tun" (a TUN
	// file descriptor from the platform).
	Mode        string `json:"mode,omitempty"`
	SocksListen string `json:"socks_listen,omitempty"`
	HTTPListen  string `json:"http_listen,omitempty"`
	TunFd       int32  `json:"tun_fd,omitempty"`
	MTU         int32  `json:"mtu,omitempty"`
	// TunDNS: the DNS server address the platform gave the TUN (tun mode,
	// optional); DNS over TLS to it is refused (engine.Options.TunDNS).
	TunDNS string `json:"tun_dns,omitempty"`
	// DirectDNS: the local network's resolvers for names that go direct
	// with split routing (macOS; IP literals, optional ports); absent: the
	// system resolver; ["tunnel"]: none is known, every name is resolved
	// through the tunnel (engine.DirectDNSTunnel).
	DirectDNS []string `json:"direct_dns,omitempty"`
	// LogLevel: none (default), error, warning, info, debug. Addresses are
	// redacted in engine logs.
	LogLevel          string `json:"log_level,omitempty"`
	HealthIntervalSec int32  `json:"health_interval_sec,omitempty"`
	HealthURL         string `json:"health_url,omitempty"`
	MemoryLimitMB     int32  `json:"memory_limit_mb,omitempty"`
	// StatsIntervalSec: how often vpn.stats events come (default 1; -1:
	// never).
	StatsIntervalSec int32 `json:"stats_interval_sec,omitempty"`
	// Profile is an engine profile (kvn/core/profile JSON). The full core
	// uses the enrolled device's profile when it is absent.
	Profile json.RawMessage `json:"profile,omitempty"`
	// Server: "" for automatic choice, else the ID of a server of the
	// profile to pin; absent: the stored choice (PinStore).
	Server *string `json:"server,omitempty"`
	// Prefer is the server to try first in automatic mode (the last
	// working one; the full core knows it itself).
	Prefer string `json:"prefer,omitempty"`
}

// Stats are traffic counters since the start, in bytes.
type Stats struct {
	Uplink         int64 `json:"uplink"`
	Downlink       int64 `json:"downlink"`
	DirectUplink   int64 `json:"direct_uplink"`
	DirectDownlink int64 `json:"direct_downlink"`
}

func (s Stats) add(o Stats) Stats {
	return Stats{s.Uplink + o.Uplink, s.Downlink + o.Downlink, s.DirectUplink + o.DirectUplink, s.DirectDownlink + o.DirectDownlink}
}

// Status is the vpn.state result.
type Status struct {
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	// Link: whether the server answers through the tunnel (Link*
	// constants); empty when the VPN is not running or nothing watches.
	Link      string     `json:"link,omitempty"`
	Mode      string     `json:"mode,omitempty"`
	Source    string     `json:"source,omitempty"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	// Server is the server the engine runs, while the VPN runs.
	Server *ServerInfo `json:"server,omitempty"`
	Stats  Stats       `json:"stats"`
}

// PinStore keeps the chosen mode: "" for automatic, else the pinned
// server's ID. The full core keeps it with the device's state; without
// one, the host keeps it in memory.
type PinStore interface {
	Pinned() (string, error)
	SetPinned(server string) error
}

type memPins struct {
	mu sync.Mutex
	v  string
}

func (m *memPins) Pinned() (string, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.v, nil }
func (m *memPins) SetPinned(s string) error {
	m.mu.Lock()
	m.v = s
	m.mu.Unlock()
	return nil
}

// Host owns one engine.
type Host struct {
	emit func(typ string, data any)
	eng  *engine.Engine

	mu        sync.Mutex // serializes start/stop/switches and guards the fields below
	sess      *session   // the running VPN; nil when stopped
	stopStats context.CancelFunc
	prober    Prober      // runs with the enrolled profile
	reqProber Prober      // runs with a profile from the request
	pins      PinStore    // never nil
	profileFn ProfileFunc // the profile vpn.servers lists while stopped (Register)

	// candidate checks one server through a short tunnel of its own
	// (docs/M3.md, 6.2); tests replace it.
	candidate func(ctx context.Context, profileJSON string) (time.Duration, error)
	// sequential: candidates are checked one by one (the Apple extension,
	// for its memory budget), else all at once.
	sequential bool

	// The link monitor of the current run (nil: none), and whether the UI
	// is in the foreground (vpn.monitor).
	mon        atomic.Pointer[monitor]
	foreground atomic.Bool
	// onForeground is told each vpn.monitor (the full core schedules list
	// updates while the UI is visible).
	onForeground atomic.Pointer[func(bool)]
	// switching: the engine is being restarted with another server; its
	// stop and start are not reported as vpn.state.
	switching atomic.Bool
	timings   timings
	sw        switchTimings

	resMu   sync.Mutex
	results map[string]probeResult // the last check of each server, by ID
}

// New returns a host emitting events through emit.
func New(emit func(typ string, data any)) *Host {
	h := &Host{emit: emit, timings: defaultTimings, sw: defaultSwitchTimings, pins: &memPins{},
		candidate: nodeprobe.Probe, results: map[string]probeResult{}}
	h.eng = engine.New(listener{h})
	return h
}

// SetProber enables the link monitor (and with it automatic failover) for
// runs with the enrolled device's profile (SourceEnrolled). Call before
// vpn.start.
func (h *Host) SetProber(p Prober) {
	h.mu.Lock()
	h.prober = p
	h.mu.Unlock()
}

// SetRequestProber enables the link monitor for runs with a profile from
// the request (the Apple extension, which has no other kind: EngineProber).
func (h *Host) SetRequestProber(p Prober) {
	h.mu.Lock()
	h.reqProber = p
	h.mu.Unlock()
}

// SetPinStore sets where the chosen mode is kept.
func (h *Host) SetPinStore(s PinStore) {
	h.mu.Lock()
	h.pins = s
	h.mu.Unlock()
}

// SetCandidateCheck replaces how a candidate server is checked (default:
// nodeprobe.Probe, a short tunnel of its own); the full core checks
// through its client's tunnels, which tests replace.
func (h *Host) SetCandidateCheck(fn func(ctx context.Context, profileJSON string) (time.Duration, error)) {
	h.mu.Lock()
	h.candidate = fn
	h.mu.Unlock()
}

// SetSequentialProbes makes the host check candidates one at a time.
func (h *Host) SetSequentialProbes(on bool) {
	h.mu.Lock()
	h.sequential = on
	h.mu.Unlock()
}

// SetForeground tells the link monitor whether the UI is visible: then
// it confirms the link every few seconds instead of every few minutes.
func (h *Host) SetForeground(fg bool) {
	h.foreground.Store(fg)
	if m := h.mon.Load(); m != nil {
		m.setForeground(fg)
	}
	if fn := h.onForeground.Load(); fn != nil {
		(*fn)(fg)
	}
}

// Foreground reports whether the UI said it is visible (vpn.monitor).
func (h *Host) Foreground() bool { return h.foreground.Load() }

// OnForeground sets a function told of each vpn.monitor.
func (h *Host) OnForeground(fn func(fg bool)) { h.onForeground.Store(&fn) }

// Check probes the server now (or joins a probe under way) and returns
// the state. Without a monitor it returns the state at once.
func (h *Host) Check(ctx context.Context) *Status {
	if m := h.mon.Load(); m != nil {
		m.check(ctx)
	}
	return h.Status()
}

type listener struct{ h *Host }

func (l listener) OnStateChanged(state int32, message string) {
	if l.h.switching.Load() {
		return // a switch: the VPN stays up for the platform and the UI
	}
	l.h.emit("vpn.state", map[string]string{"state": stateNames[state], "message": message})
}

// OnLink makes the host's listener an engine.LinkListener.
func (l listener) OnLink(ok bool) {
	if m := l.h.mon.Load(); m != nil {
		m.onLink(ok)
	}
}

func (l listener) OnHealth(latencyMs int64, errMessage string) {
	if errMessage != "" {
		l.h.emit("vpn.health", map[string]any{"ok": false, "error": errMessage})
		return
	}
	l.h.emit("vpn.health", map[string]any{"ok": true, "latency_ms": latencyMs})
}

// Start starts the engine with profileJSON: with the pinned server, else
// (automatic) with req.Prefer if the profile has it, else with the
// profile's first VLESS server.
func (h *Host) Start(req StartRequest, profileJSON, source string) (*Status, error) {
	opts := engine.NewOptions()
	switch req.Mode {
	case "", "proxy":
		req.Mode = "proxy"
		if req.SocksListen == "" && req.HTTPListen == "" {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "proxy mode needs socks_listen or http_listen")
		}
		opts.Mode, opts.SocksListen, opts.HTTPListen = engine.ModeProxy, req.SocksListen, req.HTTPListen
	case "tun":
		if req.TunFd <= 0 {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "tun mode needs tun_fd")
		}
		opts.Mode, opts.TunFd = engine.ModeTUN, req.TunFd
	default:
		return nil, callapi.Errorf(callapi.CodeBadRequest, "mode must be proxy or tun")
	}
	lvl, ok := logLevels[req.LogLevel]
	if !ok {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "bad log_level %q", req.LogLevel)
	}
	if req.MTU < 0 || req.HealthIntervalSec < 0 || req.MemoryLimitMB < 0 || req.StatsIntervalSec < -1 {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "negative mtu, health_interval_sec, memory_limit_mb or stats_interval_sec")
	}
	opts.MTU, opts.LogLevel, opts.HealthIntervalSec, opts.HealthURL, opts.MemoryLimitMB =
		req.MTU, lvl, req.HealthIntervalSec, req.HealthURL, req.MemoryLimitMB
	if req.TunDNS != "" {
		if req.Mode != "tun" {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "tun_dns needs tun mode")
		}
		if a, err := netip.ParseAddr(req.TunDNS); err != nil || a.Zone() != "" {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "tun_dns must be an IP address")
		}
		opts.TunDNS = req.TunDNS
	}
	dd, err := directDNS(req.DirectDNS)
	if err != nil {
		return nil, err
	}
	opts.DirectDNS = dd
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "invalid profile: %v", err)
	}
	servers := vlessServers(p)
	if len(servers) == 0 {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "invalid profile: no vless server")
	}
	if req.Server != nil && *req.Server != "" && find(servers, *req.Server) < 0 {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "server %q is not in the profile", *req.Server)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if st := h.eng.State(); st == engine.StateStarting || st == engine.StateRunning || st == engine.StateStopping {
		return nil, callapi.Errorf(CodeRunning, "the VPN is already %s", stateNames[st])
	}
	var pin string
	if req.Server != nil {
		pin = *req.Server
		if err := h.pins.SetPinned(pin); err != nil {
			return nil, err
		}
	} else if pin, _ = h.pins.Pinned(); pin != "" && find(servers, pin) < 0 {
		// The pinned server left the profile: automatic again.
		pin = ""
		h.pins.SetPinned("")
	}
	first := pin
	if first == "" {
		first = servers[0].ID
		if req.Prefer != "" && find(servers, req.Prefer) >= 0 {
			first = req.Prefer
		}
	}
	if err := h.eng.Start(withFirst(p, first), opts); err != nil {
		return nil, callapi.Errorf(CodeStart, "%v", err)
	}
	now := time.Now().UTC()
	s := &session{mode: req.Mode, source: source, startedAt: now, opts: *opts, prof: p, servers: servers,
		cur: first, pinned: pin != "", reason: ReasonStart, since: now, hold: h.sw.hold}
	h.sess = s
	every := time.Second
	if req.StatsIntervalSec > 0 {
		every = time.Duration(req.StatsIntervalSec) * time.Second
	}
	if req.StatsIntervalSec != -1 {
		ctx, cancel := context.WithCancel(context.Background())
		h.stopStats = cancel
		go h.statsLoop(ctx, every)
	}
	h.startMonitorLocked(s)
	h.emitServerLocked(s, "")
	return h.statusLocked(), nil
}

func (h *Host) statsLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.mu.Lock()
			var st *Stats
			if h.sess != nil && h.eng.State() == engine.StateRunning {
				v := h.sess.base.add(stats(h.eng.Stats()))
				st = &v
			}
			h.mu.Unlock()
			if st != nil {
				h.emit("vpn.stats", *st)
			}
		}
	}
}

func stats(s *engine.Stats) Stats {
	return Stats{Uplink: s.Uplink, Downlink: s.Downlink, DirectUplink: s.DirectUplink, DirectDownlink: s.DirectDownlink}
}

// Stop stops the engine (a no-op when it is not running).
func (h *Host) Stop() (*Status, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopStats != nil {
		h.stopStats()
		h.stopStats = nil
	}
	if m := h.mon.Swap(nil); m != nil {
		m.close()
	}
	err := h.eng.Stop()
	h.sess = nil
	if err != nil {
		return nil, fmt.Errorf("stop: %w", err)
	}
	return h.statusLocked(), nil
}

// Status reports the engine state with counters.
func (h *Host) Status() *Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusLocked()
}

func (h *Host) statusLocked() *Status {
	st := &Status{State: stateNames[h.eng.State()], LastError: h.eng.LastError(), Stats: stats(h.eng.Stats())}
	if s := h.sess; s != nil {
		t := s.startedAt
		st.Mode, st.Source, st.StartedAt, st.Server = s.mode, s.source, &t, s.info()
		st.Stats = s.base.add(st.Stats)
	}
	if m := h.mon.Load(); m != nil && st.State == "running" {
		st.Link = m.linkState()
	}
	return st
}

// RunningWith returns the engine if it runs a profile from source.
func (h *Host) RunningWith(source string) *engine.Engine {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess != nil && h.sess.source == source && h.eng.State() == engine.StateRunning {
		return h.eng
	}
	return nil
}

// RunningProfile returns the profile of the running VPN (nil when it is
// stopped): its servers and its routing, as the engine got them.
func (h *Host) RunningProfile() *profile.Profile {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil {
		return nil
	}
	p := *h.sess.prof
	return &p
}

// ProfileFunc picks the profile for a vpn.start request: its own, or (in
// the full core) the enrolled device's.
type ProfileFunc func(req *StartRequest) (profileJSON, source string, err error)

// RequestProfile uses only the profile in the request.
func RequestProfile(req *StartRequest) (string, string, error) {
	if len(req.Profile) == 0 {
		return "", "", callapi.Errorf(CodeNoProfile, "vpn.start needs a profile")
	}
	return string(req.Profile), SourceRequest, nil
}

// monitorRequest is the vpn.monitor request.
type monitorRequest struct {
	Foreground bool `json:"foreground"`
}

type selectRequest struct {
	Server string `json:"server"`
}

type serversRequest struct {
	Probe bool `json:"probe"`
}

type updateRequest struct {
	Profile json.RawMessage `json:"profile"`
	// DirectDNS: new local resolvers (macOS, after a network change);
	// absent: unchanged, [] : the system resolver, ["tunnel"]: none known.
	DirectDNS *[]string `json:"direct_dns,omitempty"`
	// TunFd: a new TUN descriptor (Android, after it established a new
	// interface with other per-app lists); the engine moves to it.
	TunFd *int32 `json:"tun_fd,omitempty"`
}

// directDNS checks vpn.start's and vpn.update's direct_dns and returns
// it in engine.Options form.
func directDNS(list []string) (string, error) {
	if len(list) == 1 && strings.TrimSpace(list[0]) == engine.DirectDNSTunnel {
		return engine.DirectDNSTunnel, nil
	}
	aps, err := profile.ParseDirectDNS(list)
	if err != nil {
		return "", callapi.Errorf(callapi.CodeBadRequest, "%v", err)
	}
	out := make([]string, len(aps))
	for i, ap := range aps {
		out[i] = profile.FormatAddrPort(ap)
	}
	return strings.Join(out, ","), nil
}

// checkTimeout bounds vpn.check (a probe asks the device tunnel, then
// the enrollment user: two calls of up to 10 s each, plus tunnel starts).
const checkTimeout = 40 * time.Second

func simple[Req any](fn func(ctx context.Context, req *Req) (any, error)) callapi.Method {
	return callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(ctx context.Context, _ *callapi.Reporter) (any, error) { return fn(ctx, req) }}, nil
	}}
}

// Register adds vpn.start, vpn.stop, vpn.state, vpn.check, vpn.monitor,
// vpn.select, vpn.servers and vpn.update to d.
func (h *Host) Register(d *callapi.Dispatcher, profile ProfileFunc) {
	h.mu.Lock()
	h.profileFn = profile
	h.mu.Unlock()
	d.Register("vpn.start", simple(func(_ context.Context, req *StartRequest) (any, error) {
		p, src, err := profile(req)
		if err != nil {
			return nil, err
		}
		return h.Start(*req, p, src)
	}))
	d.Register("vpn.stop", simple(func(context.Context, *struct{}) (any, error) { return h.Stop() }))
	d.Register("vpn.state", simple(func(context.Context, *struct{}) (any, error) { return h.Status(), nil }))
	d.Register("vpn.check", simple(func(ctx context.Context, _ *struct{}) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		return h.Check(ctx), nil
	}))
	d.Register("vpn.monitor", simple(func(_ context.Context, req *monitorRequest) (any, error) {
		h.SetForeground(req.Foreground)
		return h.Status(), nil
	}))
	d.Register("vpn.select", simple(func(_ context.Context, req *selectRequest) (any, error) { return h.Select(req.Server) }))
	d.Register("vpn.servers", simple(func(ctx context.Context, req *serversRequest) (any, error) {
		return h.Servers(ctx, req.Probe)
	}))
	d.Register("vpn.update", simple(func(_ context.Context, req *updateRequest) (any, error) {
		if len(req.Profile) == 0 && req.DirectDNS == nil && req.TunFd == nil {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "vpn.update needs a profile, direct_dns or tun_fd")
		}
		if req.TunFd != nil && *req.TunFd <= 0 {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "tun_fd must be a descriptor")
		}
		if req.DirectDNS != nil {
			dd, err := directDNS(*req.DirectDNS)
			if err != nil {
				return nil, err
			}
			if err := h.SetDirectDNS(dd); err != nil {
				return nil, err
			}
		}
		if len(req.Profile) > 0 {
			if err := h.UpdateRequestProfile(string(req.Profile)); err != nil {
				return nil, err
			}
		}
		if req.TunFd != nil {
			if err := h.SetTunFd(*req.TunFd); err != nil {
				return nil, err
			}
		}
		return h.Status(), nil
	}))
}

// codeOf is the call error code of err, if it has one.
func codeOf(err error) string {
	var ce *callapi.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}
