// Package kvntunnel is the engine-only surface of the kvn core, for the
// Apple Network Extension (packet tunnel provider): there the VPN engine
// runs in its own process with a hard memory budget, while the app process
// uses the full core (package kvncore). This package links the engine and
// the call machinery only: no admin code, SSH, provisioning or client
// enrollment.
//
// The interface is the full core's, restricted to the vpn methods
// (including server choice and failover, docs/M3.md 6.7):
//
//	t := kvntunnel.NewTunnel(listener)
//	t.Call("vpn.start", `{"mode":"tun","tun_fd":5,"profile":{...}}`)
//
// The profile comes from the app (full core: vpn.config). Methods, events
// and error codes: docs/CORE-API.md.
//
// Bind with gomobile (see the Makefile target apple): gomobile bind
// -target=macos,ios ./kvntunnel.
package kvntunnel

import (
	"time"

	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/vpnhost"
	"kvn/internal/version"
)

// EventListener receives events as JSON strings
// ({"seq":..,"type":..,"time":..,"data":{..}}), in order, from one
// goroutine (not the main thread).
type EventListener interface {
	OnEvent(eventJSON string)
}

// Tunnel hosts the engine.
type Tunnel struct {
	d   *callapi.Dispatcher
	vpn *vpnhost.Host
}

// NewTunnel returns a tunnel host; listener may be nil.
func NewTunnel(listener EventListener) *Tunnel {
	var deliver func(string)
	if listener != nil {
		deliver = listener.OnEvent
	}
	t := &Tunnel{d: callapi.NewDispatcher(deliver, nil)}
	t.vpn = vpnhost.New(t.d.Emit)
	// No device key here: the link is checked with any answer of the node
	// through the running tunnel, and candidates one at a time (the
	// extension's memory budget). The app checks access and keeps the
	// chosen mode (vpn.start "server", vpn.select).
	t.vpn.SetRequestProber(vpnhost.EngineProber)
	t.vpn.SetSequentialProbes(true)
	t.vpn.Register(t.d, vpnhost.RequestProfile)
	registerCommon(t.d)
	return t
}

// Call runs a method and returns the JSON response envelope
// ({"result":..} or {"error":{"code":..,"message":..}}). Safe to call from
// any thread, concurrently.
func (t *Tunnel) Call(method, requestJSON string) string { return t.d.Call(method, requestJSON) }

// Close stops the engine and the event stream.
func (t *Tunnel) Close() {
	t.vpn.Stop()
	t.d.Close(5 * time.Second)
}

// Version is the kvn version.
func Version() string { return version.Version }

func registerCommon(d *callapi.Dispatcher) {
	d.Register("core.version", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"version": version.Version, "xray_core": engine.CoreVersion(), "api": callapi.APIVersion,
			"surface": "tunnel"}, nil
	}))
	d.Register("core.methods", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"methods": d.Methods()}, nil
	}))
}
