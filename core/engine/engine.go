// Package engine is the kvn client VPN engine: the API the client app
// embeds (through gomobile on Android/iOS/macOS, cgo/c-shared on Windows)
// to carry traffic. It wraps xray-core used as a library.
//
// The exported surface is kept gomobile-friendly: only basic types,
// pointers to structs with basic fields, and callback interfaces with
// basic-typed methods. Profiles cross the boundary as JSON (see package
// kvn/core/profile).
//
// Two modes:
//   - proxy mode: local SOCKS5/HTTP inbounds, no TUN (desktop testing,
//     tests, and the short API connections of spec 4.5);
//   - TUN mode: packets from a TUN file descriptor provided by the platform
//     (Android VpnService, Apple NEPacketTunnelProvider).
//
// Only one engine can run in TUN mode per process: xray takes the TUN fd
// from a process-wide environment variable.
//
// The app does not bind this package directly: it uses kvn/core/kvncore
// (and kvn/core/kvntunnel in the Apple Network Extension), whose vpn.*
// methods run the engine. Bindings: "make android" and "make apple" in
// the repository root (gomobile and gobind are pinned as module tools).
// -checklinkname=0 is required on Android: a transitive dependency
// (github.com/wlynxg/anet, via xray's finalmask/realm) uses go:linkname,
// and xray's own Android release builds pass the same flag.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	"kvn/core/internal/xrayconf"
	"kvn/core/profile"
)

// Engine states, reported through Listener.OnStateChanged.
const (
	StateStopped  = 0
	StateStarting = 1
	StateRunning  = 2
	StateStopping = 3
	StateFailed   = 4
)

// Modes for Options.Mode.
const (
	ModeProxy = 0
	ModeTUN   = 1
	// ModeDial opens no local proxy and no TUN: the tunnel is used only
	// by Go code in the process through DialContext (client API calls,
	// docs/M2.md 3.3-3.4).
	ModeDial = 2
)

// Log levels for Options.LogLevel and Logger.Log.
const (
	LogNone    = 0
	LogError   = 1
	LogWarning = 2
	LogInfo    = 3
	LogDebug   = 4
)

// Listener receives engine events. Methods are called from engine
// goroutines, never while the engine holds its lock, so they may call back
// into the engine. Implementations must be safe for concurrent use.
type Listener interface {
	// OnStateChanged reports a state transition; message explains
	// StateFailed and is empty otherwise.
	OnStateChanged(state int32, message string)
	// OnHealth reports a periodic health check (Options.HealthIntervalSec):
	// latency of a request through the tunnel, or an error message.
	OnHealth(latencyMs int64, errMessage string)
}

// Options are the platform-provided settings that are not part of the
// profile.
type Options struct {
	// Mode is ModeProxy or ModeTUN.
	Mode int32
	// SocksListen / HTTPListen: host:port of local proxies in ModeProxy
	// ("127.0.0.1:1080"); empty disables. At least one is required.
	SocksListen string
	HTTPListen  string
	// TunFd is the TUN file descriptor in ModeTUN. The engine duplicates
	// it; the caller keeps ownership of the original.
	TunFd int32
	// MTU of the TUN (0: 1500).
	MTU int32
	// LogLevel is one of the Log* constants (default LogNone).
	LogLevel int32
	// LogDestinations disables redaction of addresses in log messages.
	// Off by default: the engine does not log where users go.
	LogDestinations bool
	// HealthIntervalSec > 0 enables periodic health checks reported via
	// Listener.OnHealth.
	HealthIntervalSec int32
	// HealthURL is fetched by health checks (default DefaultHealthURL).
	HealthURL string
	// MemoryLimitMB > 0 sets a soft Go heap limit (runtime/debug), for the
	// Apple Network Extension memory cap: the limit for the engine without
	// routing rules. At each start the engine adds an allowance for the
	// rules of the profile it runs (RulesAllowanceMB), so that large lists
	// do not keep the garbage collector running.
	MemoryLimitMB int32
	// TunDNS is the DNS server address the platform gave the TUN
	// (ModeTUN, optional): TCP 853 to it is refused so that systems trying
	// DNS over TLS first fall back to plain DNS, which the engine answers
	// (docs/M5.md, 8.2).
	TunDNS string
	// DirectDNS are the local network's resolvers for names that go direct
	// with split routing, comma-separated IP literals with optional ports
	// (profile.ParseDirectDNS); empty: the system resolver of the engine's
	// process; DirectDNSTunnel: none is known, every name is resolved
	// through the tunnel (the macOS extension's fallback).
	DirectDNS string
}

// DirectDNSTunnel as Options.DirectDNS: no resolver of the local network
// is known, so names that go direct are resolved through the tunnel too
// (docs/M5.md, 17.9). The connections still follow the rules.
const DirectDNSTunnel = "tunnel"

// RulesAllowanceMB is what MemoryLimitMB grows by for routing rules of
// these sizes: about twice what they cost in the running engine (a domain
// ~0.5 KB with DNS by rules, a network ~0.2 KB; docs/M5.md, 9 and 17.7),
// so that the soft limit stays above the live heap with room for the
// garbage collector. Nothing for no rules.
func RulesAllowanceMB(c profile.Counts) int32 {
	kb := int64(c.Domains) + int64(c.CIDRs)/2 // keywords and regexps are among the domains
	return int32((kb + 1023) / 1024)
}

// NewOptions returns default options for proxy mode.
func NewOptions() *Options { return &Options{Mode: ModeProxy} }

// DefaultHealthURL answers 204 quickly and is reachable from most networks.
const DefaultHealthURL = "https://www.gstatic.com/generate_204"

// Stats are traffic counters since Start, in bytes.
type Stats struct {
	// Uplink/Downlink went through the tunnel.
	Uplink   int64
	Downlink int64
	// DirectUplink/DirectDownlink bypassed the tunnel (LAN, route lists).
	DirectUplink   int64
	DirectDownlink int64
}

// Engine runs one profile at a time.
type Engine struct {
	listener Listener

	mu      sync.Mutex
	state   int32
	inst    *core.Instance
	stats   stats.Manager
	tunMode bool
	stopHC  context.CancelFunc
	opts    Options
	lastErr string
	link    *linkWatch // nil unless the listener is a LinkListener
	server  string     // ID of the profile server it connects to
}

// New creates an engine. listener may be nil.
func New(listener Listener) *Engine { return &Engine{listener: listener} }

// tunOwner guards the process-wide TUN fd environment variable.
var tunOwner struct {
	sync.Mutex
	e *Engine
}

// Start starts the engine with a profile (JSON, see kvn/core/profile).
// It returns once xray is running (inbounds listening, TUN attached); it
// does not wait for the server to be reachable, see CheckHealth.
func (e *Engine) Start(profileJSON string, opts *Options) error {
	if opts == nil {
		opts = NewOptions()
	}
	o := *opts
	e.mu.Lock()
	if e.state == StateStarting || e.state == StateRunning || e.state == StateStopping {
		e.mu.Unlock()
		return errors.New("engine: already running")
	}
	e.state = StateStarting
	e.mu.Unlock()
	e.emitState(StateStarting, "")

	inst, sm, server, err := e.start(profileJSON, o)
	var link *linkWatch
	if ll, ok := e.listener.(LinkListener); ok && err == nil {
		link = newLinkWatch(ll.OnLink)
		if werr := watchProxy(inst, link); werr != nil {
			inst.Close()
			tunOwner.Lock()
			if tunOwner.e == e {
				tunOwner.e = nil
			}
			tunOwner.Unlock()
			err = fmt.Errorf("engine: link watch: %w", werr)
		}
	}
	if err != nil {
		e.mu.Lock()
		e.state, e.lastErr = StateFailed, err.Error()
		e.mu.Unlock()
		e.emitState(StateFailed, err.Error())
		return err
	}
	addRunning(inst, o.Mode)
	e.mu.Lock()
	e.inst, e.stats, e.opts, e.tunMode, e.link, e.server = inst, sm, o, o.Mode == ModeTUN, link, server
	e.state, e.lastErr = StateRunning, ""
	if o.HealthIntervalSec > 0 {
		var ctx context.Context
		ctx, e.stopHC = context.WithCancel(context.Background())
		go e.healthLoop(ctx, time.Duration(o.HealthIntervalSec)*time.Second, o.HealthURL)
	}
	e.mu.Unlock()
	e.emitState(StateRunning, "")
	return nil
}

// start builds and starts xray; it returns the ID of the server it
// connects to (the profile's first VLESS server, see xrayconf.Build).
func (e *Engine) start(profileJSON string, o Options) (*core.Instance, stats.Manager, string, error) {
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return nil, nil, "", err
	}
	xo, err := xrayOptions(o)
	if err != nil {
		return nil, nil, "", err
	}
	cfgJSON, err := xrayconf.Build(p, xo)
	if err != nil {
		return nil, nil, "", err
	}
	srv, err := p.FirstVLESS()
	if err != nil {
		return nil, nil, "", err
	}
	cfg, err := serial.LoadJSONConfig(strings.NewReader(string(cfgJSON)))
	if err != nil {
		return nil, nil, "", fmt.Errorf("engine: xray config: %w", err)
	}
	if o.MemoryLimitMB > 0 {
		debug.SetMemoryLimit(int64(o.MemoryLimitMB+RulesAllowanceMB(p.Routing.Counts())) << 20)
	}
	setLogSink(o.LogDestinations)

	if o.Mode == ModeTUN {
		if o.TunFd <= 0 {
			return nil, nil, "", errors.New("engine: TUN mode needs a file descriptor")
		}
		tunOwner.Lock()
		if tunOwner.e != nil && tunOwner.e != e {
			tunOwner.Unlock()
			return nil, nil, "", errors.New("engine: another engine owns the TUN")
		}
		tunOwner.e = e
		// Read by xray's tun inbound when it starts (it dups the fd).
		os.Setenv(platform.TunFdKey, strconv.Itoa(int(o.TunFd)))
		tunOwner.Unlock()
	}
	inst, err := core.New(cfg)
	if err == nil {
		err = inst.Start()
		if err != nil {
			inst.Close()
		}
	}
	if o.Mode == ModeTUN {
		tunOwner.Lock()
		os.Unsetenv(platform.TunFdKey)
		if err != nil {
			tunOwner.e = nil
		}
		tunOwner.Unlock()
	}
	if err != nil {
		return nil, nil, "", fmt.Errorf("engine: start xray: %w", err)
	}
	sm, _ := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	return inst, sm, srv.ID, nil
}

func xrayOptions(o Options) (xrayconf.Options, error) {
	levels := map[int32]string{LogNone: "none", LogError: "error", LogWarning: "warning", LogInfo: "info", LogDebug: "debug"}
	lvl, ok := levels[o.LogLevel]
	if !ok {
		return xrayconf.Options{}, fmt.Errorf("engine: bad log level %d", o.LogLevel)
	}
	xo := xrayconf.Options{LogLevel: lvl, MTU: int(o.MTU), TunDNS: o.TunDNS}
	if strings.TrimSpace(o.DirectDNS) == DirectDNSTunnel {
		xo.DirectDNSTunnel = true
	} else if strings.TrimSpace(o.DirectDNS) != "" {
		dd, err := profile.ParseDirectDNS(strings.Split(o.DirectDNS, ","))
		if err != nil {
			return xo, fmt.Errorf("engine: %w", err)
		}
		xo.DirectDNS = dd
	}
	switch o.Mode {
	case ModeProxy:
		xo.Mode, xo.SocksListen, xo.HTTPListen = xrayconf.ModeProxy, o.SocksListen, o.HTTPListen
	case ModeTUN:
		xo.Mode = xrayconf.ModeTUN
	case ModeDial:
		xo.Mode = xrayconf.ModeDial
	default:
		return xo, fmt.Errorf("engine: unknown mode %d", o.Mode)
	}
	return xo, nil
}

// Stop stops the engine and closes all connections. Stopping a stopped
// engine is a no-op.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if e.state != StateRunning {
		e.mu.Unlock()
		return nil
	}
	e.state = StateStopping
	inst, stopHC, tun := e.inst, e.stopHC, e.tunMode
	e.stopHC = nil
	e.mu.Unlock()
	e.emitState(StateStopping, "")

	// Not waiting for the health loop: a listener may call Stop from
	// OnHealth. The loop's check is cancelled and it reports nothing more.
	if stopHC != nil {
		stopHC()
	}
	err := inst.Close()
	removeRunning(inst)
	if tun {
		tunOwner.Lock()
		if tunOwner.e == e {
			tunOwner.e = nil
		}
		tunOwner.Unlock()
	}
	e.mu.Lock()
	e.inst, e.stats, e.state, e.link, e.server = nil, nil, StateStopped, nil, ""
	e.mu.Unlock()
	debug.FreeOSMemory()
	e.emitState(StateStopped, "")
	return err
}

// State returns the current state (State* constants).
func (e *Engine) State() int32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Server returns the ID of the profile server the running engine connects
// to (its first VLESS server), or "" when it is not running.
func (e *Engine) Server() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != StateRunning {
		return ""
	}
	return e.server
}

// LastError returns the message of the last failure, or "".
func (e *Engine) LastError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastErr
}

// LastAnswer returns when a TCP connection through the tunnel last got an
// answer from the server side, in Unix milliseconds (the start time if
// none did yet); 0 when the engine is not running or its listener is not
// a LinkListener.
func (e *Engine) LastAnswer() int64 {
	e.mu.Lock()
	w := e.link
	e.mu.Unlock()
	if w == nil {
		return 0
	}
	return w.last().UnixMilli()
}

// Stats returns traffic counters since Start (zero when not running).
func (e *Engine) Stats() *Stats {
	e.mu.Lock()
	sm := e.stats
	e.mu.Unlock()
	s := &Stats{}
	if sm == nil {
		return s
	}
	get := func(tag, dir string) int64 {
		if c := sm.GetCounter("outbound>>>" + tag + ">>>traffic>>>" + dir); c != nil {
			return c.Value()
		}
		return 0
	}
	s.Uplink, s.Downlink = get(xrayconf.TagProxy, "uplink"), get(xrayconf.TagProxy, "downlink")
	s.DirectUplink, s.DirectDownlink = get(xrayconf.TagDirect, "uplink"), get(xrayconf.TagDirect, "downlink")
	return s
}

func (e *Engine) emitState(state int32, msg string) {
	if e.listener != nil {
		e.listener.OnStateChanged(state, msg)
	}
}

// healthTimeoutMs bounds one periodic health check.
const healthTimeoutMs = 10000

func (e *Engine) healthLoop(ctx context.Context, every time.Duration, url string) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		cctx, cancel := context.WithTimeout(ctx, healthTimeoutMs*time.Millisecond)
		ms, err := e.checkHealth(cctx, url)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if e.listener != nil {
			if err != nil {
				e.listener.OnHealth(-1, err.Error())
			} else {
				e.listener.OnHealth(ms, "")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// instance returns the running xray instance.
func (e *Engine) instance() (*core.Instance, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != StateRunning || e.inst == nil {
		return nil, errors.New("engine: not running")
	}
	return e.inst, nil
}

// withTimeout is a helper for gomobile-facing millisecond timeouts.
func withTimeout(ms int32) (context.Context, context.CancelFunc) {
	if ms <= 0 {
		ms = 10000
	}
	return context.WithTimeout(context.Background(), time.Duration(ms)*time.Millisecond)
}

// xray keeps the DNS client and the outbound manager of the instance it
// created last in package variables of transport/internet
// (InitSystemDialer, called by core.New): the dialer uses them for
// "dialerProxy" (the TUN's DNS outbound forwards through the proxy that
// way) and for resolving names. Left alone, they point at an instance after
// it is closed — keeping all its memory, the route lists included, until
// the next start (docs/M5.md, 9) — and a short tunnel (a candidate check, a
// call through a temporary tunnel) started while the VPN runs takes them
// over and leaves them on its own closed instance. So the engine sets them
// itself after every start and stop: to the running instance that matters
// most (TUN, then proxy, then the latest dial-only one), or to nothing.
var running struct {
	sync.Mutex
	list []runningInst
}

type runningInst struct {
	inst *core.Instance
	mode int32
}

func addRunning(inst *core.Instance, mode int32) {
	running.Lock()
	defer running.Unlock()
	running.list = append(running.list, runningInst{inst, mode})
	installDialerLocked()
}

func removeRunning(inst *core.Instance) {
	running.Lock()
	defer running.Unlock()
	for i, r := range running.list {
		if r.inst == inst {
			// slices.Delete clears the vacated slot: a stale pointer in the
			// backing array would keep the instance alive.
			running.list = slices.Delete(running.list, i, i+1)
			break
		}
	}
	installDialerLocked()
}

func installDialerLocked() {
	var best *core.Instance
	rank := func(m int32) int {
		switch m {
		case ModeTUN:
			return 3
		case ModeProxy:
			return 2
		}
		return 1
	}
	bestRank := 0
	for _, r := range running.list {
		if k := rank(r.mode); k >= bestRank {
			best, bestRank = r.inst, k
		}
	}
	if best == nil {
		internet.InitSystemDialer(nil, nil)
		return
	}
	dc, _ := best.GetFeature(dns.ClientType()).(dns.Client)
	om, _ := best.GetFeature(outbound.ManagerType()).(outbound.Manager)
	internet.InitSystemDialer(dc, om)
}
