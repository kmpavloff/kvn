package kvntunnel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/xraytest"
)

type recorder struct {
	mu     sync.Mutex
	events []map[string]any
}

func (r *recorder) OnEvent(s string) {
	var e map[string]any
	json.Unmarshal([]byte(s), &e)
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) byType(typ string) []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []map[string]any
	for _, e := range r.events {
		if e["type"] == typ {
			out = append(out, e)
		}
	}
	return out
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func call(t *testing.T, tn *Tunnel, method string, req any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(req)
	var env map[string]any
	if err := json.Unmarshal([]byte(tn.Call(method, string(b))), &env); err != nil {
		t.Fatal(err)
	}
	return env
}

// The engine-only surface carries traffic in proxy mode (as the extension
// does in TUN mode) and reports state and counters as events.
func TestTunnelProxyTraffic(t *testing.T) {
	srv := xraytest.Start(t)
	prof, err := engine.ProfileFromLink(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	tn := NewTunnel(rec)
	defer tn.Close()
	socks := freePort(t)
	if env := call(t, tn, "vpn.start", map[string]any{"socks_listen": socks}); env["error"].(map[string]any)["code"] != "no_profile" {
		t.Fatalf("start without profile: %v", env)
	}
	env := call(t, tn, "vpn.start", map[string]any{"socks_listen": socks, "profile": json.RawMessage(prof), "stats_interval_sec": 1})
	if env["error"] != nil || env["result"].(map[string]any)["state"] != "running" {
		t.Fatalf("vpn.start: %v", env)
	}
	if env := call(t, tn, "vpn.start", map[string]any{"socks_listen": freePort(t), "profile": json.RawMessage(prof)}); env["error"].(map[string]any)["code"] != "vpn_running" {
		t.Fatalf("second start: %v", env)
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks})}}
	const size = 1 << 20
	resp, err := hc.Get(fmt.Sprintf("http://target.test/bytes?n=%d", size))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != size {
		t.Fatalf("downloaded %d bytes", n)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var down float64
		for _, e := range rec.byType("vpn.stats") {
			down = e["data"].(map[string]any)["downlink"].(float64)
		}
		if down >= size {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("vpn.stats did not report the download (last downlink %v)", down)
		}
		time.Sleep(200 * time.Millisecond)
	}
	st := call(t, tn, "vpn.state", nil)["result"].(map[string]any)
	if st["state"] != "running" || st["source"] != "request" || st["stats"].(map[string]any)["downlink"].(float64) < size {
		t.Fatalf("vpn.state: %v", st)
	}
	if st := call(t, tn, "vpn.stop", nil)["result"].(map[string]any); st["state"] != "stopped" {
		t.Fatalf("vpn.stop: %v", st)
	}
	// Events are delivered asynchronously, in order.
	var states []any
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		states = nil
		for _, e := range rec.byType("vpn.state") {
			states = append(states, e["data"].(map[string]any)["state"])
		}
		if len(states) >= 4 || time.Now().After(deadline) {
			break
		}
	}
	if fmt.Sprint(states) != "[starting running stopping stopped]" {
		t.Fatalf("vpn.state events: %v", states)
	}
	// Only the vpn methods and the generic ones are there.
	var methods []any
	for _, m := range call(t, tn, "core.methods", nil)["result"].(map[string]any)["methods"].([]any) {
		methods = append(methods, m)
	}
	if fmt.Sprint(methods) != "[core.methods core.version operation.cancel operation.get operation.list vpn.check vpn.monitor vpn.start vpn.state vpn.stop]" {
		t.Fatalf("methods: %v", methods)
	}
}
