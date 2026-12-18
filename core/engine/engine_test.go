package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"kvn/core/internal/xraytest"
	"kvn/core/profile"
)

type recorder struct {
	mu     sync.Mutex
	states []int32
	health []string
}

func (r *recorder) OnStateChanged(s int32, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s)
}

func (r *recorder) OnHealth(ms int64, e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health = append(r.health, fmt.Sprintf("%d %s", ms, e))
}

func (r *recorder) snapshot() ([]int32, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int32(nil), r.states...), append([]string(nil), r.health...)
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func socksGet(socks, target string) (int64, error) {
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: socks}), DisableKeepAlives: true}}
	resp, err := c.Get(target)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return n, fmt.Errorf("status %s", resp.Status)
	}
	return n, err
}

func TestProxyModeCarriesTraffic(t *testing.T) {
	srv := xraytest.Start(t)
	prof, err := ProfileFromLink(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	e := New(rec)
	opts := NewOptions()
	opts.SocksListen = freePort(t)
	opts.HTTPListen = freePort(t)
	opts.HealthIntervalSec = 1
	opts.HealthURL = "http://health.test/bytes?n=0"
	if os.Getenv("KVN_TEST_DEBUG") != "" {
		opts.LogLevel, opts.LogDestinations = LogDebug, true
	}
	if err := e.Start(prof, opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if e.State() != StateRunning {
		t.Fatalf("state %d", e.State())
	}
	if err := e.Start(prof, opts); err == nil {
		t.Fatal("second start accepted")
	}

	const size = 5 << 20
	n, err := socksGet(opts.SocksListen, fmt.Sprintf("http://target.test/bytes?n=%d", size))
	if err != nil || n != size {
		t.Fatalf("socks download: %d bytes, %v", n, err)
	}
	// HTTP proxy inbound too.
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: opts.HTTPListen})}}
	resp, err := hc.Get("http://target.test/bytes?n=1000")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(body) != 1000 {
		t.Fatalf("http proxy: %d bytes", len(body))
	}

	st := e.Stats()
	if st.Downlink < size || st.Uplink <= 0 {
		t.Fatalf("stats: %+v", st)
	}
	if st.DirectDownlink != 0 {
		t.Fatalf("direct traffic for a proxied download: %+v", st)
	}
	ms, err := e.CheckHealth("http://health.test/bytes?n=0", 5000)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	t.Logf("downloaded %d bytes, stats %+v, health %d ms", n, *st, ms)

	// Periodic health reports arrive (the first connection to a freshly
	// started Reality server can take ~5 s: the server probes its target).
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, h := rec.snapshot()
		ok := false
		for _, r := range h {
			ok = ok || strings.HasSuffix(r, " ")
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no successful periodic health report: %q", h)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := socksGet(opts.SocksListen, "http://target.test/bytes?n=10"); err == nil {
		t.Fatal("proxy still works after Stop")
	}
	if e.Stats().Downlink != 0 {
		t.Fatal("stats after stop")
	}
	states, _ := rec.snapshot()
	if states[0] != StateStarting || states[1] != StateRunning || states[len(states)-2] != StateStopping || states[len(states)-1] != StateStopped {
		t.Fatalf("states %v", states)
	}

	// Restart works (ports released, globals reset).
	if err := e.Start(prof, opts); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if n, err := socksGet(opts.SocksListen, "http://target.test/bytes?n=100000"); err != nil || n != 100000 {
		t.Fatalf("after restart: %d %v", n, err)
	}
	e.Stop()
}

func TestStartErrors(t *testing.T) {
	rec := &recorder{}
	e := New(rec)
	if err := e.Start("{}", nil); err == nil {
		t.Fatal("empty profile accepted")
	}
	if e.State() != StateFailed || e.LastError() == "" {
		t.Fatalf("state %d err %q", e.State(), e.LastError())
	}
	srv := xraytest.Start(t)
	prof, _ := ProfileFromLink(srv.Link)
	if err := e.Start(prof, &Options{Mode: ModeTUN}); err == nil {
		t.Fatal("TUN without fd accepted")
	}
	if err := e.Start(prof, &Options{Mode: ModeProxy}); err == nil {
		t.Fatal("proxy without listeners accepted")
	}
	// A port in use.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	if err := e.Start(prof, &Options{Mode: ModeProxy, SocksListen: l.Addr().String()}); err == nil {
		e.Stop()
		t.Fatal("busy port accepted")
	}
	if e.Stop() != nil || e.State() != StateFailed {
		t.Fatal("stop after failure")
	}
}

func TestProfileAPI(t *testing.T) {
	srv := xraytest.Start(t)
	prof, err := ProfileFromLink(srv.Link + "\n\n" + srv.Link + "\n")
	if err != nil {
		t.Fatal(err)
	}
	p, err := profile.Parse([]byte(prof))
	if err != nil || len(p.Servers) != 2 {
		t.Fatalf("%v %s", err, prof)
	}
	if ValidateProfile(prof) != nil || ValidateProfile(`{"version":1}`) == nil {
		t.Fatal("ValidateProfile")
	}
	cfg, err := XrayConfig(prof, &Options{Mode: ModeTUN, MTU: 1400})
	if err != nil || !strings.Contains(cfg, `"protocol": "tun"`) {
		t.Fatalf("XrayConfig: %v", err)
	}
	if !strings.HasPrefix(CoreVersion(), "26.") {
		t.Fatalf("core version %s", CoreVersion())
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"app/dispatcher: taking detour [proxy] for [tcp:www.example.com:443]":     "app/dispatcher: taking detour [proxy] for [tcp:<addr>]",
		"proxy/freedom: dial udp:[2001:db8::1]:53 failed":                         "proxy/freedom: dial udp:<addr> failed",
		"failed to dial 203.0.113.7:443: connection refused":                      "failed to dial <ip>: connection refused",
		"lookup api.telegram.org on 1.1.1.1: timeout":                             "lookup <host> on <ip>: timeout",
		"transport/internet/tcp: dialing to 2001:db8::5 (handler.go:12) io error": "transport/internet/tcp: dialing to <ip> (handler.go:12) io error",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoggerRedactsByDefault(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	SetLogger(loggerFunc(func(level int32, s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() }))
	defer SetLogger(nil)
	srv := xraytest.Start(t)
	prof, _ := ProfileFromLink(srv.Link)
	e := New(nil)
	opts := &Options{Mode: ModeProxy, SocksListen: freePort(t), LogLevel: LogDebug}
	if err := e.Start(prof, opts); err != nil {
		t.Fatal(err)
	}
	socksGet(opts.SocksListen, "http://secret-destination.test/bytes?n=10")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	<-ctx.Done()
	cancel()
	e.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(lines) == 0 {
		t.Fatal("no log lines at debug level")
	}
	for _, l := range lines {
		if strings.Contains(l, "secret-destination") || strings.Contains(l, "198.18.0.10") {
			t.Fatalf("destination in log: %s", l)
		}
	}
	t.Logf("%d debug lines, e.g. %q", len(lines), lines[len(lines)/2])
}

type loggerFunc func(int32, string)

func (f loggerFunc) Log(l int32, s string) { f(l, s) }

type countingProtector struct{ n atomic.Int32 }

func (p *countingProtector) Protect(fd int32) bool { p.n.Add(1); return fd > 0 }

// The engine's outgoing sockets go through the protector (Android:
// VpnService.protect) before they connect.
func TestSocketProtector(t *testing.T) {
	srv := xraytest.Start(t)
	prof, _ := ProfileFromLink(srv.Link)
	p := &countingProtector{}
	SetSocketProtector(p)
	defer SetSocketProtector(nil)
	e := New(nil)
	opts := &Options{Mode: ModeProxy, SocksListen: freePort(t)}
	if err := e.Start(prof, opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if n, err := socksGet(opts.SocksListen, "http://target.test/bytes?n=1000"); err != nil || n != 1000 {
		t.Fatalf("download: %d %v", n, err)
	}
	if p.n.Load() == 0 {
		t.Fatal("protector not called")
	}
	t.Logf("protector called %d times", p.n.Load())
}

type stopOnHealth struct {
	e    *Engine
	done chan struct{}
}

func (s *stopOnHealth) OnStateChanged(int32, string) {}
func (s *stopOnHealth) OnHealth(int64, string) {
	s.e.Stop()
	select {
	case <-s.done:
	default:
		close(s.done)
	}
}

// A listener may stop the engine from a health callback without deadlock.
func TestStopFromHealthCallback(t *testing.T) {
	srv := xraytest.Start(t)
	prof, _ := ProfileFromLink(srv.Link)
	l := &stopOnHealth{done: make(chan struct{})}
	l.e = New(l)
	if err := l.e.Start(prof, &Options{Mode: ModeProxy, SocksListen: freePort(t), HealthIntervalSec: 1, HealthURL: "http://h.test/bytes?n=0"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.done:
	case <-time.After(20 * time.Second):
		t.Fatal("no health callback")
	}
	if l.e.State() != StateStopped {
		t.Fatalf("state %d", l.e.State())
	}
}

// ModeDial opens no local listener; Go code dials through the tunnel by
// name (the client API path of docs/M2.md 3.3).
func TestDialMode(t *testing.T) {
	srv := xraytest.Start(t)
	prof, err := ProfileFromLink(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	e := New(nil)
	if _, err := e.DialContext(context.Background(), "tcp", "x:80"); err == nil {
		t.Fatal("dial on a stopped engine")
	}
	if e.Server() != "" {
		t.Fatal("server of a stopped engine")
	}
	if err := e.Start(prof, &Options{Mode: ModeDial}); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	// The engine connects to the profile's first VLESS server.
	p, _ := profile.Parse([]byte(prof))
	if first, _ := p.FirstVLESS(); first == nil || first.ID == "" || e.Server() != first.ID {
		t.Fatalf("server %q, profile %+v", e.Server(), p.Servers)
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: e.DialContext, DisableKeepAlives: true}}
	// The test server redirects every connection to its HTTP server; the
	// name is never resolved locally (".invalid").
	resp, err := hc.Get("http://api.kvn.invalid/bytes?n=1000")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != 1000 {
		t.Fatalf("got %d bytes", n)
	}
	if _, err := e.DialContext(context.Background(), "udp", "x:53"); err == nil {
		t.Fatal("udp dial accepted")
	}
}

// heapAfterGC is the live Go heap after collections (cleanups of weak
// caches run between them).
func heapAfterGC() int64 {
	for range 4 {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// After Stop the memory of the rules is released at once, not at the next
// start (docs/M5.md, 9): xray keeps the last instance's DNS client and
// outbound manager in package variables (transport/internet), and the
// engine clears them when no engine runs.
func TestStopReleasesMemory(t *testing.T) {
	srv := xraytest.Start(t)
	p, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	r := profile.Rule{Action: profile.ActionDirect}
	for i := range 100000 {
		r.Domains = append(r.Domains, fmt.Sprintf("domain:site%d.example%d.ru", i, i%97))
	}
	for i := range 20000 {
		r.CIDRs = append(r.CIDRs, fmt.Sprintf("10.%d.%d.0/24", i>>8%256, i%256))
	}
	p.Routing = profile.Routing{Rules: []profile.Rule{r}}
	b, _ := p.JSON()
	pj := string(b)
	p, r, b = nil, profile.Rule{}, nil
	base := heapAfterGC()
	e := New(nil)
	for cycle := range 2 {
		if err := e.Start(pj, &Options{Mode: ModeProxy, SocksListen: freePort(t)}); err != nil {
			t.Fatal(err)
		}
		inst := weak.Make(e.inst)
		runningHeap := heapAfterGC()
		e.Stop()
		stopped := heapAfterGC()
		t.Logf("cycle %d: heap %d MB before, %d MB running, %d MB after Stop", cycle, base>>20, runningHeap>>20, stopped>>20)
		if runningHeap-base < 30<<20 {
			t.Fatalf("the rules took only %d MB: the check measures nothing", (runningHeap-base)>>20)
		}
		if inst.Value() != nil || stopped-base > 8<<20 {
			t.Fatalf("after Stop: instance alive %v, heap %d MB over the start", inst.Value() != nil, (stopped-base)>>20)
		}
	}
}

// DialContext goes through the tunnel whatever the routing rules say
// (downloads of lists, health checks, the client API: docs/M5.md 8.4):
// with "direct" as the default and a direct rule for the name, the
// connection still reaches the server through the proxy, for every mode.
func TestDialContextIgnoresRouting(t *testing.T) {
	srv := xraytest.Start(t)
	p, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{
		{Action: profile.ActionDirect, Domains: []string{"domain:lists.example.org", "domain:invalid"}, CIDRs: []string{"0.0.0.0/1", "128.0.0.0/1"}}}}
	b, _ := p.JSON()
	for _, opts := range []*Options{{Mode: ModeDial}, {Mode: ModeProxy, SocksListen: freePort(t)}} {
		e := New(nil)
		if err := e.Start(string(b), opts); err != nil {
			t.Fatal(err)
		}
		before := srv.Requests()
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: e.DialContext, DisableKeepAlives: true}}
		var n int64
		// A list's host and our own service name (the node's client API).
		for _, u := range []string{"http://lists.example.org/bytes?n=100", "http://api.kvn.invalid/bytes?n=100"} {
			resp, err := hc.Get(u)
			if err != nil {
				e.Stop()
				t.Fatalf("mode %d: %v", opts.Mode, err)
			}
			k, _ := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			n += k
		}
		e.Stop()
		if n != 200 || srv.Requests() != before+2 {
			t.Fatalf("mode %d: %d bytes, %d requests at the server", opts.Mode, n, srv.Requests()-before)
		}
	}
}

// The soft memory limit grows with the rules of the profile at each
// start (docs/M5.md, 17.9): a limit below the rules' live heap would keep
// the garbage collector running in the Apple extension.
func TestMemoryLimitAllowsForRules(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prev)
	if a := RulesAllowanceMB(profile.Counts{}); a != 0 {
		t.Fatalf("allowance without rules: %d", a)
	}
	if a := RulesAllowanceMB(profile.Counts{Domains: 76695, CIDRs: 27348}); a < 85 || a > 95 {
		t.Fatalf("allowance for all four presets: %d MB", a)
	}
	base, err := profile.FromLinks("vless://11111111-2222-4333-8444-555555555555@127.0.0.1:1?security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=SqMqcGYXQIyDgGuUgfOEYzMh3gX5aNTmHhP6eAXyQ0Q&sid=0123456789abcdef#n")
	if err != nil {
		t.Fatal(err)
	}
	domains := make([]string, 10240)
	for i := range domains {
		domains[i] = fmt.Sprintf("full:site%d.example.ru", i)
	}
	for _, c := range []struct {
		rules []profile.Rule
		want  int64
	}{
		{nil, 30},
		{[]profile.Rule{{Action: profile.ActionDirect, Domains: domains, CIDRs: []string{"198.51.100.0/24", "203.0.113.0/24"}}}, 30 + 11},
	} {
		p := *base
		p.Routing = profile.Routing{Rules: c.rules}
		b, _ := p.JSON()
		e := New(nil)
		if err := e.Start(string(b), &Options{Mode: ModeProxy, SocksListen: freePort(t), MemoryLimitMB: 30}); err != nil {
			t.Fatal(err)
		}
		got := debug.SetMemoryLimit(-1) >> 20
		e.Stop()
		if got != c.want {
			t.Fatalf("%d rules: limit %d MB, want %d", len(c.rules), got, c.want)
		}
	}
}
