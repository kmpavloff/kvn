package kvncore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/core/client"
	"kvn/core/internal/fakenode"
	"kvn/core/profile"
)

type routingResult struct {
	ID            string          `json:"id"`
	Mode          string          `json:"mode"`
	ModeEffective string          `json:"mode_effective"`
	Network       json.RawMessage `json:"network"`
	Device        struct {
		Rules []struct {
			Entry  string `json:"entry"`
			Action string `json:"action"`
		} `json:"rules"`
		Lists []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Action  string `json:"action"`
			Enabled bool   `json:"enabled"`
			Source  string `json:"source"`
			File    string `json:"file"`
			Domains int    `json:"domains"`
			CIDRs   int    `json:"cidrs"`
			Active  bool   `json:"active"`
			Error   string `json:"error"`
		} `json:"lists"`
	} `json:"device"`
	Totals struct {
		Domains int `json:"domains"`
		CIDRs   int `json:"cidrs"`
	} `json:"totals"`
	Limits  map[string]int `json:"limits"`
	Direct  bool           `json:"direct"`
	Summary map[string]any `json:"summary"`
}

const ruList = "# Russian sites\nru\nxn--p1ai\n0.0.0.0 bank.example.com\n198.51.100.0/24\n"

// The routing methods (docs/M5.md, 12.1): defaults, preview of an
// import, set with a new list, the engine profile, check, export, errors.
func TestRoutingMethods(t *testing.T) {
	n := newNetwork(t, "fam", "vps.fam.example")
	_, link := n.invite("phone")
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	b.fails("routing.get", nil, "not_enrolled")
	b.must("profile.accept", map[string]any{"link": link}, nil)

	var r routingResult
	b.must("routing.get", nil, &r)
	if r.ID == "" || r.Mode != "network" || r.ModeEffective != "all" || string(r.Network) != "null" || len(r.Device.Rules) != 0 ||
		len(r.Device.Lists) != 0 || r.Totals.Domains != 0 || r.Direct || r.Limits["domains"] != profile.MaxDomains || r.Limits["lists"] != 16 {
		t.Fatalf("defaults: %+v", r)
	}
	// Without settings the engine profile is M2's.
	if p := vpnConfig(t, b); p.Routing.Split() {
		t.Fatalf("default routing: %+v", p.Routing)
	}

	var pr struct {
		Format  string   `json:"format"`
		Domains int      `json:"domains"`
		CIDRs   int      `json:"cidrs"`
		Skipped int      `json:"skipped"`
		Samples []string `json:"samples"`
	}
	b.must("routing.parse", map[string]any{"text": ruList + "not a line\n"}, &pr)
	if pr.Format != "domains" || pr.Domains != 3 || pr.CIDRs != 1 || pr.Skipped != 1 || len(pr.Samples) != 4 || pr.Samples[0] != "domain:ru" {
		t.Fatalf("parse: %+v", pr)
	}
	b.fails("routing.parse", map[string]any{"text": "a b\nc d\nexample.com\n"}, CodeListInvalid)
	b.fails("routing.parse", map[string]any{"text": "x", "format": "yaml"}, "failed")

	b.rec.clear()
	b.must("routing.set", map[string]any{"mode": "except",
		"rules": []map[string]string{{"entry": "full:www.example.ru", "action": "proxy"}, {"entry": "Пример.рф", "action": "direct"}},
		"lists": []map[string]any{{"id": "ru", "name": "Russian sites", "action": "direct", "enabled": true, "text": ruList}}}, &r)
	if r.Mode != "except" || r.ModeEffective != "except" || len(r.Device.Rules) != 2 || r.Device.Rules[1].Entry != "Пример.рф" ||
		len(r.Device.Lists) != 1 || !r.Device.Lists[0].Active || r.Device.Lists[0].Domains != 3 || r.Device.Lists[0].CIDRs != 1 ||
		len(r.Device.Lists[0].File) != 64 || r.Device.Lists[0].Source != "file" || r.Totals.Domains != 5 || r.Totals.CIDRs != 1 || !r.Direct {
		t.Fatalf("set: %+v", r)
	}
	if r.Summary["rules"] != float64(2) || r.Summary["domains"] != float64(5) || r.Summary["mode_effective"] != "except" {
		t.Fatalf("summary: %+v", r.Summary)
	}
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "routing.changed" && strings.Contains(string(e.Data), r.ID) })
	file := r.Device.Lists[0].File

	// The engine profile carries the compiled rules.
	p := vpnConfig(t, b)
	if p.Routing.DefaultAction() != "proxy" || len(p.Routing.Rules) != 3 || p.Routing.Rules[0].Action != "proxy" ||
		p.Routing.Rules[0].Domains[0] != "full:www.example.ru" || p.Routing.Rules[1].Domains[0] != "domain:xn--e1afmkfd.xn--p1ai" ||
		strings.Join(p.Routing.Rules[2].Domains, ",") != "domain:ru,domain:xn--p1ai,domain:bank.example.com" {
		t.Fatalf("engine routing: %+v", p.Routing)
	}

	var cr struct {
		Action, Via, List, Name, Entry string
		ByName                         bool `json:"by_name"`
	}
	b.must("routing.check", map[string]any{"query": "www.example.ru"}, &cr)
	if cr.Action != "proxy" || cr.Via != "device_rule" || !cr.ByName {
		t.Fatalf("check exception: %+v", cr)
	}
	b.must("routing.check", map[string]any{"query": "https://shop.example.ru/x"}, &cr)
	if cr.Action != "direct" || cr.Via != "device_list" || cr.List != "ru" || cr.Name != "Russian sites" || cr.Entry != "domain:ru" {
		t.Fatalf("check list: %+v", cr)
	}
	b.must("routing.check", map[string]any{"query": "198.51.100.9"}, &cr)
	if cr.Action != "direct" || cr.ByName || cr.Entry != "198.51.100.0/24" {
		t.Fatalf("check address: %+v", cr)
	}
	b.must("routing.check", map[string]any{"id": r.ID, "query": "example.com"}, &cr)
	if cr.Action != "proxy" || cr.Via != "default" {
		t.Fatalf("check default: %+v", cr)
	}
	b.fails("routing.check", map[string]any{"query": "not a name"}, "bad_request")

	var ex struct{ Text string }
	b.must("routing.export", nil, &ex)
	if ex.Text != "# kvn: my sites\n# proxy\nfull:www.example.ru\n# direct\nПример.рф\n" {
		t.Fatalf("export: %q", ex.Text)
	}

	// Absent fields stay; a stored file is referred to by its ID.
	b.must("routing.set", map[string]any{"mode": "only"}, &r)
	if r.Mode != "only" || len(r.Device.Rules) != 2 || len(r.Device.Lists) != 1 || r.Direct != true {
		t.Fatalf("set mode only: %+v", r)
	}
	b.must("routing.set", map[string]any{"lists": []map[string]any{{"id": "ru", "action": "proxy", "enabled": false, "file": file}}}, &r)
	if r.Device.Lists[0].Active || r.Device.Lists[0].Action != "proxy" || r.Device.Lists[0].Domains != 3 {
		t.Fatalf("set list off: %+v", r)
	}

	// Errors change nothing.
	b.fails("routing.set", map[string]any{"mode": "some"}, "bad_request")
	b.fails("routing.set", map[string]any{"rules": []map[string]string{{"entry": "example.com", "action": "block"}}}, "bad_request")
	b.fails("routing.set", map[string]any{"rules": []map[string]string{{"entry": "geosite:ru", "action": "direct"}}}, "bad_request")
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"id": "x", "action": "direct", "enabled": true, "file": strings.Repeat("ab", 32)}}}, "bad_request")
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"id": "x", "action": "direct", "enabled": true, "text": "a b\nc d\nx.example\n"}}}, CodeListInvalid)
	many := make([]map[string]string, 1001)
	for i := range many {
		many[i] = map[string]string{"entry": "d" + strconv.Itoa(i) + ".example.com", "action": "direct"}
	}
	b.fails("routing.set", map[string]any{"rules": many}, CodeLimitExceeded)
	half := func(first string) string {
		var big strings.Builder
		for i := range profile.MaxCIDRs/2 + 1 {
			big.WriteString(first + "." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + "\n")
		}
		return big.String()
	}
	b.fails("routing.set", map[string]any{"lists": []map[string]any{
		{"id": "a", "action": "direct", "enabled": true, "text": half("10")},
		{"id": "b", "action": "direct", "enabled": true, "text": half("11")}}}, CodeLimitExceeded)
	var after routingResult
	b.must("routing.get", nil, &after)
	if after.Mode != "only" || len(after.Device.Rules) != 2 || len(after.Device.Lists) != 1 || after.Device.Lists[0].File != file {
		t.Fatalf("after errors: %+v", after)
	}
	// The files of refused sets are not kept.
	if ents, _ := os.ReadDir(filepath.Join(b.dir, "client", client.ListsDir)); len(ents) != 1 || ents[0].Name() != file {
		t.Fatalf("list files: %v", ents)
	}
}

func vpnConfig(t *testing.T, c *testCore) *profile.Profile {
	t.Helper()
	var cfg struct {
		Profile json.RawMessage `json:"profile"`
	}
	c.must("vpn.config", nil, &cfg)
	p, err := profile.Parse(cfg.Profile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// routing.set while this core's VPN runs with the access restarts the
// engine with the new rules, without vpn.server or vpn.state events (not a
// server change; for the platform the VPN never stopped).
func TestRoutingSetRestartsEngine(t *testing.T) {
	n := newNetwork(t, "fam", "vps.fam.example")
	_, link := n.invite("phone")
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	b.must("profile.accept", map[string]any{"link": link}, nil)
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1}, nil)
	defer b.Call("vpn.stop", "")
	if p := b.vpn.RunningProfile(); p == nil || p.Routing.Split() {
		t.Fatalf("running profile: %+v", p)
	}
	// Events arrive asynchronously: the start's own first.
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "vpn.server" })
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "vpn.state" && strings.Contains(string(e.Data), "running") })
	time.Sleep(100 * time.Millisecond)
	b.rec.clear()
	b.must("routing.set", map[string]any{"mode": "only", "rules": []map[string]string{{"entry": "blocked.example", "action": "proxy"}}}, nil)
	p := b.vpn.RunningProfile()
	if p == nil || p.Routing.DefaultAction() != "direct" || len(p.Routing.Rules) != 1 || p.Routing.Rules[0].Domains[0] != "domain:blocked.example" {
		t.Fatalf("running profile after set: %+v", p)
	}
	var st struct {
		State string `json:"state"`
	}
	b.must("vpn.state", nil, &st)
	if st.State != "running" {
		t.Fatalf("state %s", st.State)
	}
	time.Sleep(200 * time.Millisecond)
	for _, e := range b.rec.all() {
		if e.Type == "vpn.server" || e.Type == "vpn.state" {
			t.Fatalf("event %s %s after a rules change", e.Type, e.Data)
		}
	}
	// The same rules again: nothing restarts.
	run := b.vpn.RunningProfile()
	b.must("routing.set", map[string]any{"mode": "only"}, nil)
	if b.vpn.RunningProfile().Routing.Default != run.Routing.Default {
		t.Fatal("routing changed")
	}
}

// Each access has its own settings; removing an access removes its
// settings and the list files no other access uses.
func TestRoutingPerAccess(t *testing.T) {
	kvn, usa := newNetwork(t, "kvn", "vps.kvn.example"), newNetwork(t, "USA", "vps.usa.example")
	_, link1 := kvn.invite("phone")
	_, link2 := usa.invite("phone")
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), nil, "")
	b.accesses.SetTunnel(fakenode.NewCluster(kvn.node, usa.node).Tunnel)
	var ps struct{}
	b.must("profile.accept", map[string]any{"link": link1}, &ps)
	var r1 routingResult
	b.must("routing.set", map[string]any{"mode": "except", "lists": []map[string]any{
		{"id": "shared", "action": "direct", "enabled": true, "text": "shared.example\n"},
		{"id": "own", "action": "direct", "enabled": true, "text": "own.example\n"}}}, &r1)
	first := r1.ID
	b.must("profile.accept", map[string]any{"link": link2}, &ps)
	var r2 routingResult
	b.must("routing.get", nil, &r2)
	if r2.ID == first || r2.Mode != "network" || len(r2.Device.Lists) != 0 {
		t.Fatalf("second access: %+v", r2)
	}
	b.must("routing.set", map[string]any{"mode": "only", "lists": []map[string]any{
		{"id": "s", "action": "proxy", "enabled": true, "text": "shared.example\n"}}}, &r2)
	if r2.Device.Lists[0].File != r1.Device.Lists[0].File {
		t.Fatal("the same text is not the same file")
	}
	b.must("routing.get", map[string]any{"id": first}, &r1)
	if r1.Mode != "except" || len(r1.Device.Lists) != 2 {
		t.Fatalf("first access after the second's set: %+v", r1)
	}
	lists := filepath.Join(b.dir, "client", client.ListsDir)
	if ents, _ := os.ReadDir(lists); len(ents) != 2 {
		t.Fatalf("list files: %v", ents)
	}
	b.must("profile.remove", map[string]any{"id": first}, nil)
	if _, err := os.Stat(filepath.Join(b.dir, "client", first)); !os.IsNotExist(err) {
		t.Fatalf("access directory left: %v", err)
	}
	ents, _ := os.ReadDir(lists)
	if len(ents) != 1 || ents[0].Name() != r2.Device.Lists[0].File {
		t.Fatalf("list files after remove: %v", ents)
	}
	b.fails("routing.get", map[string]any{"id": first}, "not_found")
}

// Per app (docs/M5.md, 10.1): one setting for the device, before and
// after enrolment; absent fields stay; errors change nothing; a damaged
// file is storage_corrupt and a save replaces it.
func TestRoutingApps(t *testing.T) {
	n := newNetwork(t, "fam", "vps.fam.example")
	_, link := n.invite("phone")
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	type apps struct {
		Mode     string         `json:"mode"`
		Packages []string       `json:"packages"`
		Limits   map[string]int `json:"limits"`
	}
	var a apps
	b.must("routing.apps_get", nil, &a)
	if a.Mode != "all" || a.Packages == nil || len(a.Packages) != 0 || a.Limits["packages"] != client.MaxApps {
		t.Fatalf("defaults: %+v", a)
	}
	b.rec.clear()
	b.must("routing.apps_set", map[string]any{"mode": "exclude", "packages": []string{"org.example.bank", "com.example.Game_2", "org.example.bank"}}, &a)
	if a.Mode != "exclude" || strings.Join(a.Packages, ",") != "com.example.Game_2,org.example.bank" {
		t.Fatalf("set: %+v", a)
	}
	e := b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "routing.apps_changed" })
	if strings.Contains(string(e.Data), "org.example") {
		t.Fatalf("the event names packages: %s", e.Data)
	}
	// One setting for the device: an access changes nothing.
	b.must("profile.accept", map[string]any{"link": link}, nil)
	b.must("routing.apps_set", map[string]any{"mode": "only"}, &a)
	if a.Mode != "only" || len(a.Packages) != 2 {
		t.Fatalf("mode only, packages kept: %+v", a)
	}

	many := make([]string, client.MaxApps+1)
	for i := range many {
		many[i] = "org.example.app" + strconv.Itoa(i)
	}
	b.fails("routing.apps_set", map[string]any{"packages": []string{}}, CodeAppsEmpty)
	b.fails("routing.apps_set", map[string]any{"mode": "some"}, "bad_request")
	b.fails("routing.apps_set", map[string]any{"packages": []string{"not a package"}}, "bad_request")
	b.fails("routing.apps_set", map[string]any{"packages": many}, CodeLimitExceeded)
	b.must("routing.apps_get", nil, &a)
	if a.Mode != "only" || len(a.Packages) != 2 {
		t.Fatalf("after errors: %+v", a)
	}
	b.must("routing.apps_set", map[string]any{"mode": "all"}, &a)
	if a.Mode != "all" || len(a.Packages) != 2 {
		t.Fatalf("all keeps the selection: %+v", a)
	}

	// A damaged file.
	path := filepath.Join(b.dir, "client", client.AppsFile)
	if err := os.WriteFile(path, []byte("not sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.fails("routing.apps_get", nil, CodeStorageCorrupt)
	b.must("routing.apps_set", map[string]any{"mode": "exclude", "packages": []string{"org.example.bank"}}, &a)
	b.must("routing.apps_get", nil, &a)
	if a.Mode != "exclude" || len(a.Packages) != 1 {
		t.Fatalf("after a save over the damage: %+v", a)
	}
}
