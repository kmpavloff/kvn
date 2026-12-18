package routing

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"

	_ "kvn/core/engine" // registers the xray features the engine uses
	"kvn/core/internal/xrayconf"
	"kvn/core/profile"
)

func TestCheck(t *testing.T) {
	fs := files(map[string]*Content{fileA: {Domains: []string{"domain:ru", "keyword:bank"}, CIDRs: []string{"198.51.100.0/24"}}})
	c := Compile(&Settings{Mode: ModeExcept,
		Rules: []Rule{{Entry: "full:www.example.ru", Action: profile.ActionProxy}, {Entry: "192.0.2.0/24", Action: profile.ActionProxy}},
		Lists: []List{{ID: "ru", Name: "Russian sites", File: fileA, Action: profile.ActionDirect, Enabled: true}}}, nil, fs)
	for q, want := range map[string]CheckResult{
		"www.example.ru":              {Query: "www.example.ru", Kind: "domain", Action: "proxy", Via: ViaDeviceRule, Entry: "full:www.example.ru", ByName: true},
		"https://WWW.Example.RU/path": {Query: "www.example.ru", Kind: "domain", Action: "proxy", Via: ViaDeviceRule, Entry: "full:www.example.ru", ByName: true},
		"shop.example.ru":             {Query: "shop.example.ru", Kind: "domain", Action: "direct", Via: ViaDeviceList, List: "ru", Name: "Russian sites", Entry: "domain:ru", ByName: true},
		"example.ru:443":              {Query: "example.ru", Kind: "domain", Action: "direct", Via: ViaDeviceList, List: "ru", Name: "Russian sites", Entry: "domain:ru", ByName: true},
		"mybank.example.com":          {Query: "mybank.example.com", Kind: "domain", Action: "direct", Via: ViaDeviceList, List: "ru", Name: "Russian sites", Entry: "keyword:bank", ByName: true},
		"пример.рф":                   {Query: "xn--e1afmkfd.xn--p1ai", Kind: "domain", Action: "proxy", Via: ViaDefault},
		"example.com":                 {Query: "example.com", Kind: "domain", Action: "proxy", Via: ViaDefault},
		"198.51.100.7":                {Query: "198.51.100.7", Kind: "ip", Action: "direct", Via: ViaDeviceList, List: "ru", Name: "Russian sites", Entry: "198.51.100.0/24"},
		"192.0.2.1":                   {Query: "192.0.2.1", Kind: "ip", Action: "proxy", Via: ViaDeviceRule, Entry: "192.0.2.0/24"},
		"192.168.1.1":                 {Query: "192.168.1.1", Kind: "ip", Action: "direct", Via: ViaLAN, Entry: "192.168.0.0/16"},
		"[fe80::1]":                   {Query: "fe80::1", Kind: "ip", Action: "direct", Via: ViaLAN, Entry: "fe80::/10"},
		"203.0.113.5":                 {Query: "203.0.113.5", Kind: "ip", Action: "proxy", Via: ViaDefault},
	} {
		got, err := c.Check(q)
		if err != nil || *got != want {
			t.Errorf("Check(%q) = %+v, %v; want %+v", q, got, err, want)
		}
	}
	for _, bad := range []string{"", "not a name", "https://", "a..b"} {
		if _, err := c.Check(bad); err == nil {
			t.Errorf("Check(%q) accepted", bad)
		}
	}
	// "All through the VPN": everything goes the default way.
	all := Compile(&Settings{Mode: ModeAll, Lists: []List{{ID: "ru", File: fileA, Action: profile.ActionDirect, Enabled: true}}}, nil, fs)
	if r, _ := all.Check("example.ru"); r.Action != "proxy" || r.Via != ViaDefault {
		t.Fatalf("mode all: %+v", r)
	}
}

// Check decides as xray's router does: for generated rule sets and
// thousands of generated names, addresses and name+address pairs, the
// action of Check is the outbound the real router (built from the config
// the engine would run) picks.
func TestCheckMatchesXray(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 18))
	seen := map[string]int{}
	for round := range 6 {
		r, names, ips := genRouting(rng, round)
		c := &Compiled{Routing: r}
		router := xrayRouter(t, r)
		n := 0
		check := func(name string, ip netip.Addr) {
			t.Helper()
			n++
			res := c.CheckTarget(name, ip)
			want := res.Action
			seen[res.Action+"/"+res.Via+"/"+strconv.FormatBool(res.ByName)]++
			got := pick(t, router, name, ip)
			if xrayconf.TagFor(want) != got {
				t.Fatalf("round %d: %q %v: Check says %s, xray picks %s\nrouting %+v", round, name, ip, want, got, r)
			}
		}
		for _, name := range names {
			check(name, netip.Addr{})
		}
		for _, ip := range ips {
			check("", ip)
		}
		for i := range 400 {
			check(names[rng.IntN(len(names))], ips[(i*7+round)%len(ips)])
		}
		t.Logf("round %d: %d rules, %d decisions agree", round, len(r.Rules), n)
	}
	// The cases cover every way to a decision.
	for _, k := range []string{"proxy/device_rule/true", "direct/device_rule/true", "block/device_rule/true", "proxy/device_rule/false",
		"direct/device_rule/false", "direct/lan/false", "proxy/default/false", "direct/default/false"} {
		if seen[k] < 20 {
			t.Errorf("only %d decisions %s: %v", seen[k], k, seen)
		}
	}
}

// genRouting makes a rule set with overlapping entries of every kind and
// queries around them.
func genRouting(rng *rand.Rand, round int) (profile.Routing, []string, []netip.Addr) {
	bases := []string{"example.com", "example.org", "example.net", "example.ru", "xn--p1ai", "ru", "sub.example.com",
		"a.b.example.org", "test-site.example", "cdn1.example.net"}
	words := []string{"bank", "shop", "cdn", "mail", "api", "video", "x"}
	actions := []string{profile.ActionProxy, profile.ActionDirect, profile.ActionBlock}
	var r profile.Routing
	if round%2 == 1 {
		r.Default = profile.ActionDirect
	}
	if round%3 == 2 {
		f := false
		r.BypassLAN = &f
	}
	var names []string
	var ips []netip.Addr
	for i := range 4 + rng.IntN(5) {
		rule := profile.Rule{Action: actions[rng.IntN(len(actions))]}
		for range 1 + rng.IntN(6) {
			b := bases[rng.IntN(len(bases))]
			switch rng.IntN(6) {
			case 0:
				rule.Domains = append(rule.Domains, "full:"+b)
			case 1:
				rule.Domains = append(rule.Domains, "keyword:"+words[rng.IntN(len(words))])
			case 2:
				if rng.IntN(3) == 0 {
					rule.Domains = append(rule.Domains, `regexp:^(www|m)\.`+strings.ReplaceAll(b, ".", `\.`)+"$")
				} else {
					rule.Domains = append(rule.Domains, "regexp:"+words[rng.IntN(len(words))]+"[0-9]")
				}
			case 3:
				rule.Domains = append(rule.Domains, b) // plain: domain
			default:
				rule.Domains = append(rule.Domains, "domain:"+b)
			}
		}
		for range rng.IntN(4) {
			switch rng.IntN(3) {
			case 0:
				p := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(rng.IntN(4)), 0}), 22+rng.IntN(11))
				rule.CIDRs = append(rule.CIDRs, p.String())
			case 1:
				rule.CIDRs = append(rule.CIDRs, "203.0.113."+strconv.Itoa(rng.IntN(8))) // bare address
			default:
				rule.CIDRs = append(rule.CIDRs, fmt.Sprintf("2001:db8:%x::/48", rng.IntN(4)))
			}
		}
		if i == 0 && round%2 == 0 {
			rule.CIDRs = append(rule.CIDRs, "10.1.0.0/16") // inside the LAN range
		}
		r.Rules = append(r.Rules, rule)
	}
	for _, b := range bases {
		names = append(names, b, "www."+b, "m."+b, "x"+b, b+".evil", "deep.sub."+b, strings.ToUpper(b))
		for _, w := range words {
			names = append(names, w+"1."+b, w+".site.example", "my"+w+"x.example")
		}
	}
	for range 200 {
		names = append(names, fmt.Sprintf("n%d.%s", rng.IntN(1000), bases[rng.IntN(len(bases))]))
	}
	for range 300 {
		switch rng.IntN(5) {
		case 0:
			ips = append(ips, netip.AddrFrom4([4]byte{198, 51, byte(rng.IntN(5)), byte(rng.IntN(256))}))
		case 1:
			ips = append(ips, netip.AddrFrom4([4]byte{203, 0, 113, byte(rng.IntN(10))}))
		case 2:
			ips = append(ips, netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", rng.IntN(5), rng.IntN(100))))
		case 3:
			ips = append(ips, []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("192.168.1.1"),
				netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fd00::1")}[rng.IntN(5)])
		default:
			ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(rng.IntN(256))}))
		}
	}
	return r, names, ips
}

func xrayRouter(t *testing.T, r profile.Routing) routing.Router {
	t.Helper()
	p, err := profile.FromLinks("vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=SqMqcGYXQIyDgGuUgfOEYzMh3gX5aNTmHhP6eAXyQ0Q&sid=0123456789abcdef#n")
	if err != nil {
		t.Fatal(err)
	}
	p.Routing = r
	b, err := xrayconf.Build(p, xrayconf.Options{Mode: xrayconf.ModeProxy, SocksListen: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(cfg) // not started: nothing listens
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	return inst.GetFeature(routing.RouterType()).(routing.Router)
}

// pick asks the router for a TCP connection to ip:443 (or to the name, if
// there is no address) with name sniffed, from the SOCKS inbound.
func pick(t *testing.T, router routing.Router, name string, ip netip.Addr) string {
	t.Helper()
	ob := &session.Outbound{}
	if ip.IsValid() {
		ob.Target = net.TCPDestination(net.IPAddress(ip.AsSlice()), 443)
		if name != "" {
			ob.RouteTarget = net.TCPDestination(net.DomainAddress(name), 443)
		}
	} else {
		ob.Target = net.TCPDestination(net.DomainAddress(name), 443)
	}
	route, err := router.PickRoute(&routingsession.Context{Inbound: &session.Inbound{Tag: xrayconf.TagSocks}, Outbound: ob})
	if err != nil {
		t.Fatalf("PickRoute: %v", err)
	}
	return route.GetOutboundTag()
}

// All the layers of docs/M5.md 3.1 compiled together — the person's
// sites, their lists, the network's lists (entries and a preset), the
// mode's default — decide as xray's router does, and every layer decides
// some of the cases.
func TestCheckLayersMatchXray(t *testing.T) {
	fs := files(map[string]*Content{
		fileA:      {Domains: []string{"domain:example.ru", "keyword:shop"}, CIDRs: []string{"198.51.100.0/24"}},
		"ru-local": {Domains: []string{"domain:ru", "domain:xn--p1ai"}, CIDRs: []string{"198.51.0.0/16"}},
	})
	dev := &Settings{Rules: []Rule{
		{Entry: "bank.example.ru", Action: profile.ActionProxy},
		{Entry: "203.0.113.0/28", Action: profile.ActionDirect},
		{Entry: "full:www.example.org", Action: profile.ActionDirect},
	}, Lists: []List{{ID: "mine", Name: "Mine", File: fileA, Action: profile.ActionDirect, Enabled: true}}}
	net := &Network{Mode: ModeExcept, Lists: []NetworkList{
		{ID: "work", Name: "Work", Action: profile.ActionProxy, Source: "inline", Domains: []string{"domain:shop.example.ru", "domain:example.org"},
			CIDRs: []string{"198.51.100.128/25", "203.0.113.0/24"}},
		{ID: "ru", Name: "Russian sites", Action: profile.ActionDirect, Source: "preset", Preset: "ru-local", Domains: []string{"domain:ru", "domain:xn--p1ai"},
			CIDRs: []string{"198.51.0.0/16"}},
	}}
	names := []string{"bank.example.ru", "www.bank.example.ru", "example.ru", "shop.example.ru", "eshop.example.com", "www.example.org",
		"example.org", "a.example.org", "mail.ru", "xn--e1afmkfd.xn--p1ai", "example.com", "kvn.example", "ru"}
	ips := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.200"), netip.MustParseAddr("198.51.7.1"),
		netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("203.0.113.100"), netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("10.0.0.1")}
	seen := map[string]bool{}
	for _, mode := range []string{ModeNetwork, ModeExcept, ModeOnly, ModeAll} {
		s := *dev
		s.Mode = mode
		c := Compile(&s, net, fs)
		router := xrayRouter(t, c.Routing)
		check := func(name string, ip netip.Addr) {
			t.Helper()
			res := c.CheckTarget(name, ip)
			seen[res.Via] = true
			if got := pick(t, router, name, ip); xrayconf.TagFor(res.Action) != got {
				t.Fatalf("mode %s: %q %v: Check says %s (%s %s), xray picks %s", mode, name, ip, res.Action, res.Via, res.List, got)
			}
		}
		for _, n := range names {
			check(n, netip.Addr{})
			for _, ip := range ips {
				check(n, ip)
			}
		}
		for _, ip := range ips {
			check("", ip)
		}
	}
	for _, via := range []string{ViaLAN, ViaDeviceRule, ViaDeviceList, ViaNetworkList, ViaDefault} {
		if !seen[via] {
			t.Errorf("no decision by %s: %v", via, seen)
		}
	}
	// The order itself: the person's entry before their list before the
	// network's lists, the network's entries before its preset.
	c := Compile(dev, net, fs)
	for q, want := range map[string]string{
		"bank.example.ru": ViaDeviceRule + "/", "shop.example.ru": ViaDeviceList + "/mine",
		"a.example.org": ViaNetworkList + "/work", "mail.ru": ViaNetworkList + "/ru", "198.51.100.200": ViaDeviceList + "/mine",
		"198.51.7.1": ViaNetworkList + "/ru", "example.com": ViaDefault + "/",
	} {
		r, _ := c.Check(q)
		if r.Via+"/"+r.List != want {
			t.Errorf("%s: %s/%s, want %s", q, r.Via, r.List, want)
		}
	}
	if r, _ := c.Check("mail.ru"); r.Preset != "ru-local" || r.Name != "Russian sites" {
		t.Errorf("network preset: %+v", r)
	}
}
