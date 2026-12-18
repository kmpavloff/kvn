package kvncore

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type clusterRoutingResult struct {
	Routing *struct {
		Mode  string `json:"mode"`
		Lists []struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Action  string   `json:"action"`
			Source  string   `json:"source"`
			Preset  string   `json:"preset"`
			URL     string   `json:"url"`
			Entries []string `json:"entries"`
			Domains int      `json:"domains"`
			CIDRs   int      `json:"cidrs"`
		} `json:"lists"`
		UpdatedAt time.Time `json:"updated_at"`
	} `json:"routing"`
	Unreadable bool `json:"unreadable"`
	Servers    []struct {
		Name    string `json:"name"`
		Routing *bool  `json:"routing"`
	} `json:"servers"`
	Presets  []map[string]any `json:"presets"`
	Limits   map[string]int   `json:"limits"`
	Delivery *struct {
		Delivered int `json:"delivered"`
		Servers   int `json:"servers"`
	} `json:"delivery"`
}

type netRoutingResult struct {
	Mode              string `json:"mode"`
	ModeEffective     string `json:"mode_effective"`
	NetworkUnreadable bool   `json:"network_unreadable"`
	Network           *struct {
		Mode  string `json:"mode"`
		Lists []struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Source  string   `json:"source"`
			Preset  string   `json:"preset"`
			Host    string   `json:"host"`
			Entries []string `json:"entries"`
			Domains int      `json:"domains"`
			CIDRs   int      `json:"cidrs"`
			Active  bool     `json:"active"`
			Error   string   `json:"error"`
			Loading bool     `json:"loading"`
		} `json:"lists"`
	} `json:"network"`
	Actions struct {
		Proxy  bool `json:"proxy"`
		Direct bool `json:"direct"`
	} `json:"actions"`
	Direct  bool           `json:"direct"`
	Summary map[string]any `json:"summary"`
}

// The admin sets the network's rules (cluster.routing_*); a device gets
// them with its next profile: routing.get shows them apart from its own,
// routing.check names them, a running VPN takes a change of them the way
// it takes routing.set (no vpn.state, no vpn.server), routing.changed
// says so; clearing them takes them away.
func TestClusterRouting(t *testing.T) {
	n := newNetwork(t, "fam", "vps.fam.example")
	_, link := n.invite("phone")
	var r clusterRoutingResult
	n.a.must("cluster.routing_get", nil, &r)
	if r.Routing != nil || r.Unreadable || len(r.Servers) != 1 || r.Servers[0].Routing == nil || !*r.Servers[0].Routing ||
		len(r.Presets) < 4 || r.Limits["lists"] != 16 || r.Limits["entries"] != 2000 || r.Limits["bytes"] != 65536 || r.Delivery != nil {
		t.Fatalf("before: %+v", r)
	}
	env, _ := n.a.call("cluster.routing_set", map[string]any{"mode": "except", "lists": []map[string]any{
		{"preset": "ru-blocked"},
		{"id": "sites-direct", "name": "Сайты напрямую", "action": "direct", "entries": []string{"bank.kvn-test.ru", "Пример.рф", "2.56.40.0/24"}},
		{"action": "proxy", "url": "https://lists.example.org/blocked.txt"},
	}})
	if env.Error != nil {
		t.Fatalf("set: %+v", env.Error)
	}
	json.Unmarshal(env.Result, &r)
	if r.Delivery == nil || r.Delivery.Delivered != 1 || r.Delivery.Servers != 1 || !strings.Contains(strings.Join(env.Log, "\n"), "delivered to 1 of 1 servers") {
		t.Fatalf("delivery: %+v %v", r.Delivery, env.Log)
	}
	if r.Routing == nil || r.Routing.Mode != "except" || len(r.Routing.Lists) != 3 || r.Routing.Lists[0].ID != "ru-blocked" ||
		r.Routing.Lists[0].Action != "proxy" || strings.Join(r.Routing.Lists[1].Entries, ",") != "bank.kvn-test.ru,пример.рф,2.56.40.0/24" ||
		r.Routing.Lists[2].ID != "url-1" || r.Routing.Lists[2].Name != "lists.example.org" || r.Routing.UpdatedAt.IsZero() {
		t.Fatalf("rules: %+v", r.Routing)
	}
	for _, c := range []struct {
		req  map[string]any
		code string
	}{
		{map[string]any{"lists": []map[string]any{{"action": "direct", "entries": []string{"printer.local"}}}}, "bad_request"},
		{map[string]any{"lists": []map[string]any{{"action": "direct", "entries": []string{"0.0.0.0/0"}}}}, "bad_request"},
		{map[string]any{"lists": []map[string]any{{"preset": "kz-direct"}}}, "bad_request"},
		{map[string]any{"lists": []map[string]any{{"action": "proxy", "url": "http://lists.example.org/x"}}}, "url_refused"},
		{map[string]any{"lists": make([]map[string]any, 17)}, "limit_exceeded"},
		{map[string]any{"mode": "network"}, "bad_request"},
		{map[string]any{"clear": true, "mode": "all"}, "bad_request"},
	} {
		n.a.fails("cluster.routing_set", c.req, c.code)
	}
	_, raw := n.a.call("cluster.routing_set", map[string]any{"lists": make([]map[string]any, 17)})
	if !strings.Contains(raw, `"limit":{"what":"lists","value":17,"max":16}`) {
		t.Fatalf("limit: %s", raw)
	}

	// The device: the network's rules apart from its own.
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	b.must("profile.accept", map[string]any{"link": link}, nil)
	var g netRoutingResult
	b.must("routing.get", nil, &g)
	if g.Mode != "network" || g.ModeEffective != "except" || g.Network == nil || g.Network.Mode != "except" || len(g.Network.Lists) != 3 {
		t.Fatalf("routing.get: %+v", g)
	}
	// The lists by URL and entries first, the preset last.
	ls := g.Network.Lists
	if ls[0].ID != "sites-direct" || ls[0].Source != "inline" || !ls[0].Active || strings.Join(ls[0].Entries, ",") != "bank.kvn-test.ru,пример.рф,2.56.40.0/24" ||
		ls[1].Source != "url" || ls[1].Host != "lists.example.org" || ls[1].Error != "not_loaded" ||
		ls[2].Preset != "ru-blocked" || !ls[2].Active || ls[2].Domains == 0 {
		t.Fatalf("network lists: %+v", ls)
	}
	if !g.Direct || !g.Actions.Direct || !g.Actions.Proxy || g.Summary["network_mode"] != "except" || g.Summary["network_lists"] != float64(3) {
		t.Fatalf("summary: %+v %+v", g.Summary, g.Actions)
	}
	if s, _ := json.Marshal(g.Summary); strings.Contains(string(s), "bank") || strings.Contains(string(s), "blocked.txt") {
		t.Fatalf("summary names entries or URLs: %s", s)
	}
	var chk struct {
		Action string `json:"action"`
		Via    string `json:"via"`
		List   string `json:"list"`
		Name   string `json:"name"`
		Preset string `json:"preset"`
	}
	b.must("routing.check", map[string]any{"query": "www.bank.kvn-test.ru"}, &chk)
	if chk.Action != "direct" || chk.Via != "network_list" || chk.List != "sites-direct" || chk.Name != "Сайты напрямую" {
		t.Fatalf("check: %+v", chk)
	}
	b.must("routing.check", map[string]any{"query": "rutracker.org"}, &chk)
	if chk.Via != "network_list" || chk.Preset != "ru-blocked" {
		t.Fatalf("check preset: %+v", chk)
	}

	// The engine profile has the network's rules; the Apple extension asks
	// for it without them (no split tunnelling on macOS before M5.5).
	if p := vpnConfig(t, b); len(p.Routing.Rules) != 2 || p.Routing.DefaultAction() != "proxy" {
		t.Fatalf("vpn.config: %+v", p.Routing)
	}
	var cfg struct {
		Profile json.RawMessage `json:"profile"`
	}
	b.must("vpn.config", map[string]any{"without_routing": true}, &cfg)
	if strings.Contains(string(cfg.Profile), `"routing"`) || len(cfg.Profile) < 100 {
		t.Fatalf("vpn.config without routing: %s", cfg.Profile)
	}

	// The VPN runs; the admin changes the mode; the next profile brings it.
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1}, nil)
	defer b.Call("vpn.stop", "")
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "vpn.state" && strings.Contains(string(e.Data), "running") })
	if p := b.vpn.RunningProfile(); p == nil || p.Routing.DefaultAction() != "proxy" || len(p.Routing.Rules) != 2 {
		t.Fatalf("running profile: %+v", p)
	}
	time.Sleep(100 * time.Millisecond)
	b.rec.clear()
	n.a.must("cluster.routing_set", map[string]any{"mode": "only"}, nil)
	// profile.refresh goes through the running engine, which has no node
	// to reach here: the refresh through the fake node's tunnel, then what
	// profile.refresh does with its result.
	refresh := func() {
		t.Helper()
		cl, id, err := b.accesses.Active()
		if err != nil {
			t.Fatal(err)
		}
		st, err := cl.Refresh()
		if err != nil {
			t.Fatal(err)
		}
		b.profileResult(id, st, nil)
	}
	refresh()
	if p := b.vpn.RunningProfile(); p == nil || p.Routing.DefaultAction() != "direct" {
		t.Fatalf("running profile after the change: %+v", p)
	}
	b.rec.wait(5*time.Second, func(e event) bool {
		return e.Type == "routing.changed" && strings.Contains(string(e.Data), `"source":"network"`)
	})
	time.Sleep(200 * time.Millisecond)
	for _, e := range b.rec.all() {
		if e.Type == "vpn.server" || e.Type == "vpn.state" {
			t.Fatalf("event %s %s after the network's rules changed", e.Type, e.Data)
		}
	}
	// The person overrides: everything through the VPN.
	b.must("routing.set", map[string]any{"mode": "all"}, nil)
	if p := b.vpn.RunningProfile(); p.Routing.Split() {
		t.Fatalf("mode all: %+v", p.Routing)
	}
	b.must("routing.set", map[string]any{"mode": "network"}, nil)

	// Cleared: the device follows its own settings again.
	n.a.must("cluster.routing_set", map[string]any{"clear": true}, &r)
	if r.Routing != nil {
		t.Fatalf("after clear: %+v", r.Routing)
	}
	refresh()
	g = netRoutingResult{}
	b.must("routing.get", nil, &g)
	if g.Network != nil || g.ModeEffective != "all" {
		t.Fatalf("after clear: %+v", g)
	}
	if p := b.vpn.RunningProfile(); p.Routing.Split() {
		t.Fatalf("running after clear: %+v", p.Routing)
	}
}
