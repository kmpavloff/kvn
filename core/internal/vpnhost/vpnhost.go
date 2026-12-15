// Package vpnhost runs the VPN engine (kvn/core/engine) behind the JSON
// call interface: vpn.start, vpn.stop, vpn.state, vpn.check and
// vpn.monitor, with vpn.state, vpn.link, vpn.health and vpn.stats events.
// With a Prober (the full core), it watches whether the server answers
// through the running tunnel (monitor.go). Both app-facing surfaces use it: the
// full core (in the app process, and on Android also for the VpnService)
// and the engine-only surface for the Apple Network Extension. It does not
// import the admin side.
package vpnhost

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/callapi"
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
}

// Stats are traffic counters since the start, in bytes.
type Stats struct {
	Uplink         int64 `json:"uplink"`
	Downlink       int64 `json:"downlink"`
	DirectUplink   int64 `json:"direct_uplink"`
	DirectDownlink int64 `json:"direct_downlink"`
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
	Stats     Stats      `json:"stats"`
}

// Host owns one engine.
type Host struct {
	emit func(typ string, data any)
	eng  *engine.Engine

	mu        sync.Mutex // serializes start/stop and guards the fields below
	mode      string
	source    string
	startedAt *time.Time
	stopStats context.CancelFunc
	prober    Prober

	// The link monitor of the current run (nil: none), and whether the UI
	// is in the foreground (vpn.monitor).
	mon        atomic.Pointer[monitor]
	foreground atomic.Bool
	timings    timings
}

// New returns a host emitting events through emit.
func New(emit func(typ string, data any)) *Host {
	h := &Host{emit: emit, timings: defaultTimings}
	h.eng = engine.New(listener{h})
	return h
}

// SetProber enables the link monitor for runs with the enrolled
// device's profile (SourceEnrolled). Call before vpn.start.
func (h *Host) SetProber(p Prober) {
	h.mu.Lock()
	h.prober = p
	h.mu.Unlock()
}

// SetForeground tells the link monitor whether the UI is visible: then
// it confirms the link every few seconds instead of every few minutes.
func (h *Host) SetForeground(fg bool) {
	h.foreground.Store(fg)
	if m := h.mon.Load(); m != nil {
		m.setForeground(fg)
	}
}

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

// Start starts the engine with profileJSON.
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
	if err := engine.ValidateProfile(profileJSON); err != nil {
		return nil, callapi.Errorf(callapi.CodeBadRequest, "invalid profile: %v", err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if st := h.eng.State(); st == engine.StateStarting || st == engine.StateRunning || st == engine.StateStopping {
		return nil, callapi.Errorf(CodeRunning, "the VPN is already %s", stateNames[st])
	}
	if err := h.eng.Start(profileJSON, opts); err != nil {
		return nil, callapi.Errorf(CodeStart, "%v", err)
	}
	now := time.Now().UTC()
	h.mode, h.source, h.startedAt = req.Mode, source, &now
	every := time.Second
	if req.StatsIntervalSec > 0 {
		every = time.Duration(req.StatsIntervalSec) * time.Second
	}
	if req.StatsIntervalSec != -1 {
		ctx, cancel := context.WithCancel(context.Background())
		h.stopStats = cancel
		go h.statsLoop(ctx, every)
	}
	if h.prober != nil && source == SourceEnrolled {
		eng, probe := h.eng, h.prober
		h.mon.Store(newMonitor(h.timings, h.foreground.Load(),
			func(ctx context.Context) ProbeResult { return probe(ctx, eng) },
			func() time.Time { return time.UnixMilli(eng.LastAnswer()) },
			func(state string) { h.emit("vpn.link", map[string]string{"state": state}) }))
	}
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
			if h.eng.State() == engine.StateRunning {
				h.emit("vpn.stats", stats(h.eng.Stats()))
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
	h.mode, h.source, h.startedAt = "", "", nil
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
	st := &Status{State: stateNames[h.eng.State()], LastError: h.eng.LastError(), Mode: h.mode, Source: h.source,
		StartedAt: h.startedAt, Stats: stats(h.eng.Stats())}
	if m := h.mon.Load(); m != nil && st.State == "running" {
		st.Link = m.linkState()
	}
	return st
}

// RunningWith returns the engine if it runs a profile from source.
func (h *Host) RunningWith(source string) *engine.Engine {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.source == source && h.eng.State() == engine.StateRunning {
		return h.eng
	}
	return nil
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

// checkTimeout bounds vpn.check (a probe asks the device tunnel, then
// the enrollment user: two calls of up to 10 s each, plus tunnel starts).
const checkTimeout = 40 * time.Second

// Register adds vpn.start, vpn.stop, vpn.state, vpn.check and vpn.monitor
// to d.
func (h *Host) Register(d *callapi.Dispatcher, profile ProfileFunc) {
	d.Register("vpn.start", callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		var req StartRequest
		if err := callapi.Decode(raw, &req); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(context.Context, *callapi.Reporter) (any, error) {
			p, src, err := profile(&req)
			if err != nil {
				return nil, err
			}
			return h.Start(req, p, src)
		}}, nil
	}})
	d.Register("vpn.stop", callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		if err := callapi.Decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(context.Context, *callapi.Reporter) (any, error) { return h.Stop() }}, nil
	}})
	d.Register("vpn.state", callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		if err := callapi.Decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(context.Context, *callapi.Reporter) (any, error) { return h.Status(), nil }}, nil
	}})
	d.Register("vpn.check", callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		if err := callapi.Decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(ctx context.Context, _ *callapi.Reporter) (any, error) {
			ctx, cancel := context.WithTimeout(ctx, checkTimeout)
			defer cancel()
			return h.Check(ctx), nil
		}}, nil
	}})
	d.Register("vpn.monitor", callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		var req monitorRequest
		if err := callapi.Decode(raw, &req); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(context.Context, *callapi.Reporter) (any, error) {
			h.SetForeground(req.Foreground)
			return h.Status(), nil
		}}, nil
	}})
}
