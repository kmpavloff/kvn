package client

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/presets"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

const netURL = "https://lists.example.org/network.txt"

func networkRules() model.Routing {
	return model.Routing{Mode: model.RoutingModeExcept, Lists: []model.RoutingList{
		// A preset first in the record: it still applies after the lists
		// below (the catalogue's order, docs/M5.md 17.6).
		{ID: presets.RuBlocked, Name: "Blocked", Action: model.RoutingProxy, Preset: presets.RuBlocked},
		{ID: "banks", Name: "Banks", Action: model.RoutingDirect,
			Domains: []string{"domain:bank.example.ru", "domain:printer.local", "full:www.example.ru"},
			CIDRs:   []string{"2.56.40.0/24", "8.8.8.0/24", "192.168.0.0/16", "198.51.100.0/24"}},
		{ID: "blocked-url", Name: "More blocked", Action: model.RoutingProxy, URL: netURL},
		{ID: "future", Name: "Kazakhstan", Action: model.RoutingDirect, Preset: "kz-direct"},
	}}
}

func rulesString(c *routing.Compiled) string {
	var out []string
	for i, r := range c.Routing.Rules {
		o := c.Origins[i]
		out = append(out, r.Action+"@"+o.Via+"/"+o.List)
	}
	return strings.Join(out, " ")
}

// The network's rules come with the profile and compile after the
// device's own, in the order of docs/M5.md 3.1; "as the network says" is
// the default; the person may choose any mode, and "everything through
// the VPN" turns the network's lists off; a node that does not hand the
// rules out takes nothing away, a tombstone does.
func TestNetworkRules(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	a := openAccesses(t, t.TempDir(), routeTo(h))
	id, _, err := a.Accept(link)
	if err != nil {
		t.Fatal(err)
	}
	c := mustGet(t, a, id)
	comp, _ := c.CompiledRouting()
	if comp.Mode != routing.ModeNetwork || comp.ModeEffective != routing.ModeAll || len(comp.Routing.Rules) != 0 {
		t.Fatalf("before the network's rules: %+v", comp)
	}

	h.apply(h.sign(model.KindRouting, h.rep.ClusterID(), networkRules(), false))
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	nr, err := c.NetworkRules()
	if err != nil || nr.Rules == nil || nr.Unreadable || nr.UpdatedAt.IsZero() || nr.Stamp == "" {
		t.Fatalf("network rules: %+v %v", nr, err)
	}
	comp, _ = c.CompiledRouting()
	if comp.ModeEffective != routing.ModeExcept || comp.Routing.DefaultAction() != profile.ActionProxy {
		t.Fatalf("mode: %s", comp.ModeEffective)
	}
	if got, want := rulesString(comp), "direct@network_list/banks proxy@network_list/ru-blocked"; got != want {
		t.Fatalf("rules %q, want %q", got, want)
	}
	// Special-use names and networks are left out, a public resolver is
	// cut out of "direct".
	banks := comp.Routing.Rules[0]
	cidrs := strings.Join(banks.CIDRs, ",")
	if strings.Contains(strings.Join(banks.Domains, ","), "local") || strings.Contains(cidrs, "192.168.") || strings.Contains(cidrs, "198.51.100.") ||
		strings.Contains(cidrs, "8.8.8.0/24") || !strings.HasPrefix(cidrs, "2.56.40.0/24,") {
		t.Fatalf("banks: %+v", banks)
	}
	if r, _ := comp.Check("8.8.8.8"); r.Via != routing.ViaDefault || r.Action != profile.ActionProxy {
		t.Fatalf("resolver: %+v", r)
	}
	if r, _ := comp.Check("8.8.8.9"); r.Via != routing.ViaNetworkList || r.Action != profile.ActionDirect {
		t.Fatalf("resolver's network: %+v", r)
	}
	ns := map[string]routing.ListState{}
	for _, s := range comp.NetworkLists {
		ns[s.ID] = s
	}
	if !ns["banks"].Active || !ns[presets.RuBlocked].Active || ns["blocked-url"].Code != routing.ListNotLoaded ||
		ns["future"].Code != routing.ListUnknownPreset || ns["future"].Active {
		t.Fatalf("network lists: %+v", comp.NetworkLists)
	}
	if r, _ := comp.Check("www.bank.example.ru"); r.Via != routing.ViaNetworkList || r.List != "banks" || r.Name != "Banks" || !r.ByName {
		t.Fatalf("check: %+v", r)
	}
	if r, _ := comp.Check("rutracker.org"); r.Via != routing.ViaNetworkList || r.Preset != presets.RuBlocked || r.Action != profile.ActionProxy {
		t.Fatalf("check preset: %+v", r)
	}
	// The engine gets the same rules.
	pj, _ := c.EngineProfile()
	p, _ := profile.Parse([]byte(pj))
	if len(p.Routing.Rules) != 2 || p.Routing.Rules[0].Action != profile.ActionDirect {
		t.Fatalf("engine routing: %+v", p.Routing)
	}

	// The person's own sites and lists come first; a mode of their own
	// replaces the network's.
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeOnly, Rules: []routing.Rule{{Entry: "bank.example.ru", Action: profile.ActionProxy}}}); err != nil {
		t.Fatal(err)
	}
	comp, _ = c.CompiledRouting()
	if got, want := rulesString(comp), "proxy@device_rule/ direct@network_list/banks proxy@network_list/ru-blocked"; got != want || comp.Routing.DefaultAction() != profile.ActionDirect {
		t.Fatalf("own mode: %q (default %s)", got, comp.Routing.DefaultAction())
	}
	if r, _ := comp.Check("bank.example.ru"); r.Via != routing.ViaDeviceRule || r.Action != profile.ActionProxy {
		t.Fatalf("own rule first: %+v", r)
	}
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeAll, Rules: []routing.Rule{{Entry: "bank.example.ru", Action: profile.ActionDirect}}}); err != nil {
		t.Fatal(err)
	}
	comp, _ = c.CompiledRouting()
	if len(comp.Routing.Rules) != 0 || comp.Routing.Split() {
		t.Fatalf("everything through the VPN: %+v", comp.Routing)
	}
	for _, s := range comp.NetworkLists {
		if s.Active {
			t.Fatalf("network list active in mode all: %+v", s)
		}
	}
	if err := c.SetRouting(routing.DefaultSettings()); err != nil {
		t.Fatal(err)
	}

	// A node that does not hand the rules out (an agent before M5.4):
	// they stay.
	h.tamper = func(path string, body []byte) []byte {
		if path != clientapi.PathProfile {
			return body
		}
		var p clientapi.Profile
		json.Unmarshal(body, &p)
		var keep []state.Record
		for _, r := range p.Records {
			if r.Kind != model.KindRouting {
				keep = append(keep, r)
			}
		}
		p.Records = keep
		b, _ := json.Marshal(p)
		return b
	}
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if nr2, _ := c.NetworkRules(); nr2.Rules == nil || nr2.Stamp != nr.Stamp {
		t.Fatalf("rules lost with an old agent: %+v", nr2)
	}
	h.tamper = nil

	// A change of the rules reaches the device with the next profile.
	changed := networkRules()
	changed.Mode = model.RoutingModeOnly
	h.apply(h.sign(model.KindRouting, h.rep.ClusterID(), changed, false))
	c.Refresh()
	if comp, _ = c.CompiledRouting(); comp.ModeEffective != routing.ModeOnly {
		t.Fatalf("after the change: %s", comp.ModeEffective)
	}
	// Taken away: back to everything through the VPN.
	h.apply(h.sign(model.KindRouting, h.rep.ClusterID(), nil, true))
	c.Refresh()
	nr3, _ := c.NetworkRules()
	if comp, _ = c.CompiledRouting(); nr3.Rules != nil || nr3.Stamp == "" || comp.ModeEffective != routing.ModeAll || len(comp.NetworkLists) != 0 {
		t.Fatalf("after the deletion: %+v %+v", nr3, comp)
	}
}

// A record this version cannot read (a newer admin's mode) is kept and
// does not apply; the record of another kind an app does not know is
// kept too (an app before M5.4 treats routing so).
func TestNetworkRulesUnreadable(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	a := openAccesses(t, t.TempDir(), routeTo(h))
	id, _, err := a.Accept(link)
	if err != nil {
		t.Fatal(err)
	}
	c := mustGet(t, a, id)
	future := h.sign("routing_v9", h.rep.ClusterID(), map[string]any{"x": 1}, false)
	// The agent would refuse a routing record it cannot read from the
	// admin, and hands out only the kinds it knows: both come through the
	// profile here, as from a newer agent.
	bad := h.sign(model.KindRouting, h.rep.ClusterID(), map[string]any{"mode": "smart", "lists": []any{}}, false)
	h.tamper = func(path string, body []byte) []byte {
		if path != clientapi.PathProfile {
			return body
		}
		var p clientapi.Profile
		json.Unmarshal(body, &p)
		p.Records = append(p.Records, bad, future)
		b, _ := json.Marshal(p)
		return b
	}
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	nr, err := c.NetworkRules()
	if err != nil || nr.Rules != nil || !nr.Unreadable {
		t.Fatalf("unreadable: %+v %v", nr, err)
	}
	if comp, _ := c.CompiledRouting(); comp.ModeEffective != routing.ModeAll {
		t.Fatalf("mode: %s", comp.ModeEffective)
	}
	s, _ := c.load()
	found := false
	for _, r := range s.Records {
		found = found || r.Kind == "routing_v9"
	}
	if !found {
		t.Fatal("record of an unknown kind not kept")
	}
}

// The network's lists by URL are downloaded like the person's, through
// the tunnel, into the shared cache; the cache keeps what a network list
// uses.
func TestNetworkListsDownloaded(t *testing.T) {
	n := newListNet(t)
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	a := openAccesses(t, t.TempDir(), routeTo(h))
	id, _, err := a.Accept(link)
	if err != nil {
		t.Fatal(err)
	}
	c := mustGet(t, a, id)
	h.apply(h.sign(model.KindRouting, h.rep.ClusterID(), networkRules(), false))
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	a.SetTunnel(n.tunnel)
	a.SetListRoots(n.roots)
	n.set("lists.example.org/network.txt", "blocked-net.org\n2.56.30.0/24\n")
	n.set("community.antifilter.download/list/domains.lst", "rutracker.org\n")
	n.set("community.antifilter.download/list/community.lst", "2.56.20.0/24\n")
	n.set("raw.githubusercontent.com/1andrevich/Re-filter-lists/main/community.lst", "instagram.com\n")
	res, err := a.UpdateLists(context.Background(), c, UpdateOptions{All: true})
	if err != nil || len(res) != 2 {
		t.Fatalf("update: %+v %v", res, err)
	}
	for _, r := range res {
		if !strings.HasPrefix(r.ID, NetworkListPrefix) || r.Failure != nil || !r.Updated {
			t.Fatalf("result: %+v", r)
		}
	}
	for _, d := range n.dials {
		if d != "lists.example.org:443" && d != clientapi.ServiceAddr && !strings.Contains(d, "antifilter") && !strings.Contains(d, "githubusercontent") {
			t.Fatalf("dial %s", d)
		}
	}
	comp, _ := c.CompiledRouting()
	if r, _ := comp.Check("blocked-net.org"); r.Via != routing.ViaNetworkList || r.List != "blocked-url" || r.Action != profile.ActionProxy {
		t.Fatalf("check: %+v", r)
	}
	if r, _ := comp.Check("rutracker.org"); r.Preset != presets.RuBlocked {
		t.Fatalf("preset from the download: %+v", r)
	}
	// The cache keeps the network's copies.
	a.PruneLists()
	if cl := c.cached(asDeviceList(networkRules().Lists[2])); cl == nil || !cl.loaded() {
		t.Fatal("the network list's copy was pruned")
	}
	// Due like the person's lists: not again at once.
	if res, _ := a.UpdateLists(context.Background(), c, UpdateOptions{}); len(res) != 0 {
		t.Fatalf("not due: %+v", res)
	}
}
