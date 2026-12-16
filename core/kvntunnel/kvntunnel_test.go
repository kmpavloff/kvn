package kvntunnel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/xraytest"
	"kvn/core/profile"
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
	if fmt.Sprint(methods) != "[core.methods core.version operation.cancel operation.get operation.list vpn.check vpn.monitor vpn.select vpn.servers vpn.start vpn.state vpn.stop vpn.update]" {
		t.Fatalf("methods: %v", methods)
	}
}

// Failover in the extension's surface, with real engines and real
// candidate checks: the preferred server is dead (nothing listens on its
// port), so the link check through the running engine fails, the other
// server answers a check and the engine moves to it (docs/M3.md, 6.7).
func TestTunnelFailover(t *testing.T) {
	srv := xraytest.Start(t)
	q, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	live := q.Servers[0]
	live.ID, live.Name = "vless:live", "live"
	dead := live
	v := *live.VLESS
	v.Port, _ = strconv.Atoi(strings.TrimPrefix(freePort(t), "127.0.0.1:"))
	dead.VLESS, dead.ID, dead.Name = &v, "vless:dead", "dead"
	q.Servers = []profile.Server{live, dead}
	pj, _ := q.JSON()

	rec := &recorder{}
	tn := NewTunnel(rec)
	defer tn.Close()
	socks := freePort(t)
	env := call(t, tn, "vpn.start", map[string]any{"socks_listen": socks, "profile": json.RawMessage(pj), "prefer": "vless:dead",
		"stats_interval_sec": -1})
	if env["error"] != nil || env["result"].(map[string]any)["server"].(map[string]any)["id"] != "vless:dead" {
		t.Fatalf("vpn.start: %v", env)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := call(t, tn, "vpn.state", nil)["result"].(map[string]any)
		s := st["server"].(map[string]any)
		if s["id"] == "vless:live" && st["link"] == "up" {
			if s["reason"] != "failover" || s["from_name"] != "dead" {
				t.Fatalf("after failover: %v", s)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no failover: %v (events %v)", st, rec.byType("vpn.server"))
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Traffic goes through the live server.
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks})}}
	resp, err := hc.Get("http://target.test/bytes?n=1000")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != 1000 {
		t.Fatalf("downloaded %d bytes", n)
	}
	// The servers with their last checks: the live one answered.
	r := call(t, tn, "vpn.servers", map[string]any{})["result"].(map[string]any)
	list := r["servers"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["state"] != "up" || list[0].(map[string]any)["current"] != true {
		t.Fatalf("vpn.servers: %v", r)
	}
	// Pinning the dead one is the user's choice: no failover from it.
	if env := call(t, tn, "vpn.select", map[string]any{"server": "vless:dead"}); env["error"] != nil {
		t.Fatalf("vpn.select: %v", env)
	}
	time.Sleep(3 * time.Second)
	st := call(t, tn, "vpn.state", nil)["result"].(map[string]any)
	if s := st["server"].(map[string]any); s["id"] != "vless:dead" || s["pinned"] != true {
		t.Fatalf("pinned: %v", st)
	}
	// A new profile without the dead server: moved at once.
	q.Servers = []profile.Server{live}
	pj, _ = q.JSON()
	if env := call(t, tn, "vpn.update", map[string]any{"profile": json.RawMessage(pj)}); env["error"] != nil {
		t.Fatalf("vpn.update: %v", env)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		s := call(t, tn, "vpn.state", nil)["result"].(map[string]any)["server"].(map[string]any)
		if s["id"] == "vless:live" {
			if s["reason"] != "profile" || s["pinned"] != false {
				t.Fatalf("after vpn.update: %v", s)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("vpn.update did not move: %v", s)
		}
	}
}
