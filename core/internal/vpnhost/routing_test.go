package vpnhost

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/callapi"
	"kvn/core/profile"
)

func withRouting(t *testing.T, pj string, r profile.Routing) string {
	t.Helper()
	p, err := profile.Parse([]byte(pj))
	if err != nil {
		t.Fatal(err)
	}
	p.Routing = r
	b, _ := p.JSON()
	return string(b)
}

// New routing rules restart the engine with the same server (a new run,
// the same TUN) without vpn.server; the same rules restart nothing; new
// local resolvers restart it only with split routing. Candidate checks get
// the profile without rules.
func TestRulesChangeRestartsQuietly(t *testing.T) {
	x := newHarness(t)
	x.net.set("vless:a", ProbeUp, true)
	x.net.set("vless:b", ProbeUp, true)
	base := testProfile(t, "a", "b")
	x.start(base, nil)
	run := func() int { x.h.mu.Lock(); defer x.h.mu.Unlock(); return x.h.sess.run }
	servers := len(x.ev.of("vpn.server"))
	split := profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{{Action: profile.ActionProxy, Domains: []string{"domain:blocked.example"}}}}

	if err := x.h.UpdateProfile(withRouting(t, base, split)); err != nil {
		t.Fatal(err)
	}
	if run() != 1 || x.current() != "vless:a" || x.h.RunningProfile().Routing.DefaultAction() != profile.ActionDirect {
		t.Fatalf("run %d server %s routing %+v", run(), x.current(), x.h.RunningProfile().Routing)
	}
	if err := x.h.UpdateProfile(withRouting(t, base, split)); err != nil || run() != 1 {
		t.Fatalf("same rules: run %d, %v", run(), err)
	}
	if err := x.h.SetDirectDNS("192.0.2.53"); err != nil || run() != 2 {
		t.Fatalf("direct_dns with split routing: run %d, %v", run(), err)
	}
	if err := x.h.SetDirectDNS("192.0.2.53"); err != nil || run() != 2 {
		t.Fatalf("same direct_dns: run %d, %v", run(), err)
	}
	if err := x.h.UpdateProfile(base); err != nil || run() != 3 || x.h.RunningProfile().Routing.Split() {
		t.Fatalf("rules removed: run %d, %v", run(), err)
	}
	if err := x.h.SetDirectDNS(""); err != nil || run() != 3 {
		t.Fatalf("direct_dns without split routing: run %d, %v", run(), err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(x.ev.of("vpn.server")); n != servers {
		t.Fatalf("vpn.server events after rule changes: %d -> %d", servers, n)
	}
	if st := x.h.Status(); st.State != "running" || st.Server.Reason != ReasonStart {
		t.Fatalf("status %+v", st)
	}

	// Candidate checks: no rules in their short tunnels.
	x.h.UpdateProfile(withRouting(t, base, split))
	if p, _ := profile.Parse([]byte(single(x.h.RunningProfile(), x.h.RunningProfile().Servers[1]))); p.Routing.Split() {
		t.Fatalf("candidate profile with rules: %+v", p.Routing)
	}
}

func TestStartRequestDNSFields(t *testing.T) {
	x := newHarness(t)
	pj := testProfile(t, "a")
	for name, req := range map[string]StartRequest{
		"tun_dns in proxy mode":  {Mode: "proxy", SocksListen: freePort(t), TunDNS: "172.19.0.2"},
		"tun_dns name":           {Mode: "tun", TunFd: 3, TunDNS: "dns.example"},
		"direct_dns name":        {Mode: "proxy", SocksListen: freePort(t), DirectDNS: []string{"dns.example"}},
		"tunnel among addresses": {Mode: "proxy", SocksListen: freePort(t), DirectDNS: []string{"tunnel", "192.0.2.53"}},
		"zone":                   {Mode: "proxy", SocksListen: freePort(t), DirectDNS: []string{"fe80::1%en0"}},
	} {
		if _, err := x.h.Start(req, pj, SourceRequest); codeOf(err) != "bad_request" {
			t.Errorf("%s: %v", name, err)
		}
	}
	st, err := x.h.Start(StartRequest{Mode: "proxy", SocksListen: freePort(t), StatsIntervalSec: -1, DirectDNS: []string{"192.0.2.53", "[2001:db8::53]:5353"}}, pj, SourceRequest)
	if err != nil || st.State != "running" {
		t.Fatalf("start with direct_dns: %v", err)
	}
	x.h.mu.Lock()
	dd := x.h.sess.opts.DirectDNS
	x.h.mu.Unlock()
	if dd != "192.0.2.53,[2001:db8::53]:5353" {
		t.Fatalf("engine direct_dns %q", dd)
	}
	// No local resolver known (the macOS extension's fallback): vpn.update
	// takes it like addresses.
	d := callapi.NewDispatcher(func(string) {}, nil)
	x.h.Register(d, RequestProfile)
	if out := d.Call("vpn.update", `{"direct_dns":["tunnel"]}`); !strings.Contains(out, `"result"`) {
		t.Fatalf("vpn.update tunnel: %s", out)
	}
	if out := d.Call("vpn.update", `{"direct_dns":["tunnel","192.0.2.53"]}`); !strings.Contains(out, `"bad_request"`) {
		t.Fatalf("vpn.update tunnel with an address: %s", out)
	}
	x.h.mu.Lock()
	dd = x.h.sess.opts.DirectDNS
	x.h.mu.Unlock()
	if dd != "tunnel" {
		t.Fatalf("engine direct_dns %q", dd)
	}
}

// vpn.update tun_fd: a descriptor is needed, a proxy-mode VPN refuses it,
// a stopped one ignores it (the swap itself: TestSwapTunFd, darwin).
func TestUpdateTunFdRequest(t *testing.T) {
	x := newHarness(t)
	d := callapi.NewDispatcher(func(string) {}, nil)
	x.h.Register(d, RequestProfile)
	code := func(req string) string {
		var env struct {
			Error *struct{ Code string } `json:"error"`
		}
		if err := json.Unmarshal([]byte(d.Call("vpn.update", req)), &env); err != nil {
			t.Fatal(err)
		}
		if env.Error == nil {
			return ""
		}
		return env.Error.Code
	}
	if c := code(`{"tun_fd": 7}`); c != "" {
		t.Fatalf("stopped VPN: %q", c)
	}
	for _, req := range []string{`{}`, `{"tun_fd": 0}`, `{"tun_fd": -1}`} {
		if c := code(req); c != "bad_request" {
			t.Errorf("%s: %q", req, c)
		}
	}
	x.start(testProfile(t, "a"), nil)
	if c := code(`{"tun_fd": 7}`); c != "bad_request" {
		t.Fatalf("proxy mode: %q", c)
	}
	if st := x.h.Status(); st.State != "running" {
		t.Fatalf("state after a refused tun_fd: %+v", st)
	}
}
