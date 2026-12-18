package xrayconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"kvn/core/profile"
)

const link = "vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=SqMqcGYXQIyDgGuUgfOEYzMh3gX5aNTmHhP6eAXyQ0Q&sid=0123456789abcdef#n"

func testProfile(t *testing.T) *profile.Profile {
	t.Helper()
	p, err := profile.FromLinks(link)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type config struct {
	Log struct {
		Loglevel string `json:"loglevel"`
		Access   string `json:"access"`
		DNSLog   bool   `json:"dnsLog"`
	} `json:"log"`
	DNS struct {
		Servers []any  `json:"servers"`
		Tag     string `json:"tag"`
	} `json:"dns"`
	Inbounds []struct {
		Tag      string         `json:"tag"`
		Protocol string         `json:"protocol"`
		Listen   string         `json:"listen"`
		Port     int            `json:"port"`
		Settings map[string]any `json:"settings"`
		Sniffing map[string]any `json:"sniffing"`
	} `json:"inbounds"`
	Outbounds []struct {
		Tag            string         `json:"tag"`
		Protocol       string         `json:"protocol"`
		Settings       map[string]any `json:"settings"`
		StreamSettings map[string]any `json:"streamSettings"`
	} `json:"outbounds"`
	Routing struct {
		DomainStrategy string `json:"domainStrategy"`
		Rules          []struct {
			InboundTag  []string `json:"inboundTag"`
			Port        string   `json:"port"`
			IP          []string `json:"ip"`
			Domain      []string `json:"domain"`
			Network     string   `json:"network"`
			OutboundTag string   `json:"outboundTag"`
		} `json:"rules"`
	} `json:"routing"`
	Policy struct {
		System map[string]bool `json:"system"`
	} `json:"policy"`
}

func build(t *testing.T, p *profile.Profile, o Options) (config, []byte) {
	t.Helper()
	b, err := Build(p, o)
	if err != nil {
		t.Fatal(err)
	}
	// xray itself must accept the config, without deprecation warnings
	// (they would show up as errors in strict decoding of unknown fields).
	if _, err := serial.LoadJSONConfig(bytes.NewReader(b)); err != nil {
		t.Fatalf("xray rejects config: %v\n%s", err, b)
	}
	if _, err := serial.DecodeJSONConfigStrict(bytes.NewReader(b)); err != nil {
		t.Fatalf("strict decode: %v\n%s", err, b)
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c, b
}

func TestProxyMode(t *testing.T) {
	c, raw := build(t, testProfile(t), Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1080", HTTPListen: "127.0.0.1:1081"})
	if len(c.Inbounds) != 2 || c.Inbounds[0].Protocol != "socks" || c.Inbounds[0].Port != 1080 || c.Inbounds[0].Listen != "127.0.0.1" ||
		c.Inbounds[1].Protocol != "http" || c.Inbounds[1].Port != 1081 {
		t.Fatalf("inbounds: %+v", c.Inbounds)
	}
	if strings.Contains(string(raw), `"tun"`) {
		t.Fatal("tun inbound in proxy mode")
	}
	p := c.Outbounds[0]
	if p.Tag != TagProxy || p.Protocol != "vless" {
		t.Fatalf("first outbound %+v", p)
	}
	rs := p.StreamSettings["realitySettings"].(map[string]any)
	if p.StreamSettings["security"] != "reality" || rs["serverName"] != "www.example.com" || rs["shortId"] != "0123456789abcdef" ||
		rs["publicKey"] != "SqMqcGYXQIyDgGuUgfOEYzMh3gX5aNTmHhP6eAXyQ0Q" || rs["fingerprint"] != "chrome" {
		t.Fatalf("reality: %+v", p.StreamSettings)
	}
	user := p.Settings["vnext"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)
	if user["flow"] != "xtls-rprx-vision" || user["encryption"] != "none" {
		t.Fatalf("user: %+v", user)
	}
	// Counters for usage display.
	if !c.Policy.System["statsOutboundUplink"] || !c.Policy.System["statsOutboundDownlink"] {
		t.Fatal("outbound stats disabled")
	}
	// No proxy mode DNS hijack rule (there is no port-53 traffic to catch;
	// SOCKS clients send names, which the server resolves).
	for _, r := range c.Routing.Rules {
		if r.OutboundTag == TagDNSOut {
			t.Fatal("dns hijack in proxy mode")
		}
	}
	if c.Routing.DomainStrategy != "AsIs" {
		t.Fatal("domain strategy must not resolve names locally")
	}
}

func TestNoDestinationLogging(t *testing.T) {
	c, _ := build(t, testProfile(t), Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1080"})
	if c.Log.Access != "none" || c.Log.DNSLog || c.Log.Loglevel != "none" {
		t.Fatalf("log: %+v", c.Log)
	}
	c, _ = build(t, testProfile(t), Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1080", LogLevel: "debug"})
	if c.Log.Access != "none" || c.Log.DNSLog {
		t.Fatalf("raising the level must not enable access/DNS logs: %+v", c.Log)
	}
	if _, err := Build(testProfile(t), Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1080", LogLevel: "verbose"}); err == nil {
		t.Fatal("bad level accepted")
	}
}

// DNS in TUN mode: port 53 goes to the DNS outbound; A/AAAA are answered by
// xray's DNS client whose upstreams are IP literals routed to the proxy;
// other queries are forwarded over TCP through the proxy.
func TestTunModeDNSNoLeak(t *testing.T) {
	c, _ := build(t, testProfile(t), Options{Mode: ModeTUN, MTU: 1400})
	if len(c.Inbounds) != 1 || c.Inbounds[0].Protocol != "tun" || c.Inbounds[0].Tag != TagTun {
		t.Fatalf("inbounds: %+v", c.Inbounds)
	}
	if c.Inbounds[0].Settings["name"] != TunName || c.Inbounds[0].Settings["mtu"] != float64(1400) {
		t.Fatalf("tun settings: %+v", c.Inbounds[0].Settings)
	}
	for _, k := range []string{"autoSystemRoutingTable", "autoOutboundsInterface", "gateway"} {
		if _, ok := c.Inbounds[0].Settings[k]; ok {
			t.Fatalf("tun must not touch system routing (%s): the platform owns it", k)
		}
	}
	rules := c.Routing.Rules
	if len(rules) < 2 || rules[0].Port != "53" || len(rules[0].InboundTag) != 1 || rules[0].InboundTag[0] != TagTun || rules[0].OutboundTag != TagDNSOut {
		t.Fatalf("first rule must hijack DNS: %+v", rules)
	}
	if rules[1].InboundTag[0] != TagDNS || rules[1].OutboundTag != TagProxy || c.DNS.Tag != TagDNS {
		t.Fatalf("xray DNS traffic must be routed to the proxy: %+v", rules[1])
	}
	if fmt.Sprint(c.DNS.Servers) != fmt.Sprint(profile.DefaultDNS) {
		t.Fatalf("dns servers: %v", c.DNS.Servers)
	}
	for _, s := range c.DNS.Servers {
		if strings.Contains(fmt.Sprint(s), "+local") || strings.Contains(fmt.Sprint(s), "localhost") {
			t.Fatalf("local DNS upstream %s", s)
		}
	}
	var dnsOut map[string]any
	var stream map[string]any
	for _, o := range c.Outbounds {
		if o.Tag == TagDNSOut {
			dnsOut, stream = o.Settings, o.StreamSettings
		}
	}
	if dnsOut["address"] != "1.1.1.1" || dnsOut["port"] != float64(53) {
		t.Fatalf("dns forward upstream: %+v", dnsOut)
	}
	if dnsOut == nil || dnsOut["network"] != "tcp" || stream["sockopt"].(map[string]any)["dialerProxy"] != TagProxy {
		t.Fatalf("dns outbound must forward through the proxy: %+v %+v", dnsOut, stream)
	}
	// Sniffing is route-only: names steer routing, connections keep the IP.
	if c.Inbounds[0].Sniffing["routeOnly"] != true {
		t.Fatal("sniffing must be routeOnly")
	}
	if _, err := Build(testProfile(t), Options{Mode: ModeTUN, MTU: 100}); err == nil {
		t.Fatal("tiny MTU accepted")
	}
}

func TestRoutingRules(t *testing.T) {
	p := testProfile(t)
	p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{
		{Action: profile.ActionProxy, Domains: []string{"example.org", "domain:example.net", "full:a.example.com"}, CIDRs: []string{"198.51.100.0/24"}},
		{Action: profile.ActionBlock, Domains: []string{"keyword:ads"}},
		{Action: profile.ActionDirect, CIDRs: []string{"192.0.2.0/24"}},
	}}
	c, _ := build(t, p, Options{Mode: ModeTUN})
	r := c.Routing.Rules
	// dns hijack, dns->proxy, dns->direct, LAN direct, rule 1 domains,
	// rule 1 ip, rule 2 domains, rule 3 ip, default.
	if len(r) != 9 {
		t.Fatalf("rules: %+v", r)
	}
	if strings.Join(r[1].InboundTag, ",") != TagDNS+","+TagDNSProxy || r[1].OutboundTag != TagProxy ||
		strings.Join(r[2].InboundTag, ",") != TagDNSDirect || r[2].OutboundTag != TagDirect {
		t.Fatalf("DNS tag rules: %+v %+v", r[1], r[2])
	}
	if r[3].OutboundTag != TagDirect || len(r[3].IP) != len(LANCIDRs) {
		t.Fatalf("LAN rule: %+v", r[3])
	}
	if strings.Join(r[4].Domain, ",") != "domain:example.org,domain:example.net,full:a.example.com" || r[4].OutboundTag != TagProxy {
		t.Fatalf("rule domains: %+v", r[4])
	}
	if r[5].IP[0] != "198.51.100.0/24" || r[5].OutboundTag != TagProxy {
		t.Fatalf("rule ip: %+v", r[5])
	}
	if r[6].OutboundTag != TagBlock || r[7].OutboundTag != TagDirect || r[7].IP[0] != "192.0.2.0/24" {
		t.Fatalf("block and direct rules: %+v %+v", r[6], r[7])
	}
	if r[8].Network != "tcp,udp" || r[8].OutboundTag != TagDirect {
		t.Fatalf("default must be direct: %+v", r[8])
	}

	// Without the LAN bypass, with proxy as the default.
	f := false
	p.Routing = profile.Routing{BypassLAN: &f, Rules: []profile.Rule{{Action: profile.ActionDirect, CIDRs: []string{"192.0.2.0/24"}}}}
	c, _ = build(t, p, Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1"})
	r = c.Routing.Rules
	if len(r) != 4 || r[2].OutboundTag != TagDirect || r[3].OutboundTag != TagProxy {
		t.Fatalf("rules without LAN bypass: %+v", r)
	}
}

// Without split routing the config is exactly the one M2 generated (the
// golden files were written by the code before split routing existed).
func TestM2ConfigUnchanged(t *testing.T) {
	f := false
	for name, c := range map[string]struct {
		mut func(p *profile.Profile)
		o   Options
	}{
		"m2-proxy":     {nil, Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1080", HTTPListen: "127.0.0.1:1081"}},
		"m2-tun":       {nil, Options{Mode: ModeTUN, MTU: 1400}},
		"m2-dial":      {nil, Options{Mode: ModeDial}},
		"m2-tun-dns":   {func(p *profile.Profile) { p.DNS.Servers = []string{"tcp://9.9.9.9:5353", "8.8.8.8"} }, Options{Mode: ModeTUN, LogLevel: "warning"}},
		"m2-tun-nolan": {func(p *profile.Profile) { p.Routing.BypassLAN = &f }, Options{Mode: ModeTUN}},
		// Routing that is not split, and local resolvers given by the
		// platform (unused without split routing).
		"m2-tun/explicit-proxy": {func(p *profile.Profile) { p.Routing = profile.Routing{Default: profile.ActionProxy} },
			Options{Mode: ModeTUN, MTU: 1400, DirectDNS: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}}},
	} {
		p := testProfile(t)
		if c.mut != nil {
			c.mut(p)
		}
		_, got := build(t, p, c.o)
		file, _, _ := strings.Cut(name, "/")
		want, err := os.ReadFile("testdata/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: config differs from M2:\n%s", name, got)
		}
	}
}

type dnsServer struct {
	Address      string   `json:"address"`
	Port         int      `json:"port"`
	Domains      []string `json:"domains"`
	SkipFallback bool     `json:"skipFallback"`
	FinalQuery   bool     `json:"finalQuery"`
	Tag          string   `json:"tag"`
}

func dnsServers(t *testing.T, raw []byte) []dnsServer {
	t.Helper()
	var c struct {
		DNS struct {
			Servers []dnsServer `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c.DNS.Servers
}

// With split routing (docs/M5.md, 8.2) names are resolved by the resolver
// of their way: one DNS server per group of consecutive rules with the
// same resolver, in rule order, with skipFallback and finalQuery (no
// fallback to the other resolver); then the servers of the default action. Groups at the end with the default's resolver are left
// out.
func TestSplitDNS(t *testing.T) {
	p := testProfile(t)
	p.Routing = profile.Routing{Rules: []profile.Rule{
		{Action: profile.ActionProxy, Domains: []string{"full:a.example.ru"}},    // user exception
		{Action: profile.ActionProxy, Domains: []string{"b.example.ru"}},         // same group
		{Action: profile.ActionDirect, Domains: []string{"ru", "keyword:bank"}},  // direct list
		{Action: profile.ActionDirect, CIDRs: []string{"198.51.100.0/24"}},       // no names: no server
		{Action: profile.ActionDirect, Domains: []string{"example.su"}},          // joins the direct group
		{Action: profile.ActionBlock, Domains: []string{"ads.example.com"}},      // block: tunnel resolver
		{Action: profile.ActionDirect, Domains: []string{"full:c.example.org"}},  // another direct group
		{Action: profile.ActionProxy, Domains: []string{"trailing.example.com"}}, // as the default: left out
	}}
	_, raw := build(t, p, Options{Mode: ModeTUN})
	s := dnsServers(t, raw)
	if len(s) != 6 {
		t.Fatalf("servers: %+v", s)
	}
	tunnel := profile.DefaultDNS[0]
	if s[0].Address != tunnel || s[0].Tag != TagDNSProxy || !s[0].SkipFallback || !s[0].FinalQuery ||
		strings.Join(s[0].Domains, ",") != "full:a.example.ru,domain:b.example.ru" {
		t.Fatalf("proxy group: %+v", s[0])
	}
	if s[1].Address != "localhost" || s[1].Tag != TagDNSDirect || !s[1].SkipFallback || !s[1].FinalQuery ||
		strings.Join(s[1].Domains, ",") != "domain:ru,keyword:bank,domain:example.su" {
		t.Fatalf("direct group: %+v", s[1])
	}
	if s[2].Address != tunnel || s[2].Tag != TagDNSProxy || !s[2].FinalQuery || strings.Join(s[2].Domains, ",") != "domain:ads.example.com" {
		t.Fatalf("block group: %+v", s[2])
	}
	if s[3].Address != "localhost" || strings.Join(s[3].Domains, ",") != "full:c.example.org" {
		t.Fatalf("second direct group: %+v", s[3])
	}
	for i, d := range profile.DefaultDNS {
		if x := s[4+i]; x.Address != d || x.Tag != TagDNSProxy || len(x.Domains) != 0 || x.SkipFallback || x.FinalQuery {
			t.Fatalf("default server %d: %+v", i, x)
		}
	}

	// Default direct with resolver addresses from the platform: no
	// localhost anywhere, the local servers carry the addresses.
	p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{
		{Action: profile.ActionDirect, Domains: []string{"full:x.example.com"}},
		{Action: profile.ActionProxy, Domains: []string{"blocked.example"}},
		{Action: profile.ActionDirect, Domains: []string{"ru"}}, // as the default: left out
	}}
	direct := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("192.0.2.54:5353")}
	_, raw = build(t, p, Options{Mode: ModeTUN, DirectDNS: direct})
	if strings.Contains(string(raw), `"address": "localhost"`) {
		t.Fatalf("localhost with direct_dns:\n%s", raw)
	}
	// The local servers at the platform's addresses are asked first for
	// local names, as xray's own "localhost" server is.
	zones := strings.Join(localZones, ",")
	s = dnsServers(t, raw)
	if len(s) != 4 {
		t.Fatalf("servers: %+v", s)
	}
	if s[0].Address != "192.0.2.53" || s[0].Port != 53 || s[0].Tag != TagDNSDirect || strings.Join(s[0].Domains, ",") != zones+",full:x.example.com" {
		t.Fatalf("direct group: %+v", s[0])
	}
	if s[1].Address != tunnel || !s[1].FinalQuery || strings.Join(s[1].Domains, ",") != "domain:blocked.example" {
		t.Fatalf("proxy group: %+v", s[1])
	}
	if s[2].Address != "192.0.2.53" || s[3].Address != "192.0.2.54" || s[3].Port != 5353 || s[2].Tag != TagDNSDirect || s[3].SkipFallback ||
		strings.Join(s[2].Domains, ",") != zones || s[2].SkipFallback || len(s[3].Domains) != 0 {
		t.Fatalf("default servers: %+v", s[2:])
	}

	// Default direct without addresses: the system resolver.
	_, raw = build(t, p, Options{Mode: ModeTUN})
	s = dnsServers(t, raw)
	if len(s) != 3 || s[0].Address != "localhost" || s[2].Address != "localhost" || len(s[2].Domains) != 0 {
		t.Fatalf("servers: %+v", s)
	}

	// No local resolver known (the macOS extension's fallback): every name
	// through the tunnel's resolvers, no local server and no domains in
	// the DNS client; the connections still follow the rules.
	for _, dd := range [][]netip.AddrPort{nil, direct} {
		var c config
		c, raw = build(t, p, Options{Mode: ModeTUN, DirectDNS: dd, DirectDNSTunnel: true})
		if strings.Contains(string(raw), "localhost") || strings.Contains(string(raw), "192.0.2.53") || strings.Contains(string(raw), "home.arpa") {
			t.Fatalf("a local resolver with DirectDNSTunnel:\n%s", raw)
		}
		s = dnsServers(t, raw)
		if len(s) != len(profile.DefaultDNS) {
			t.Fatalf("servers: %+v", s)
		}
		for i, d := range profile.DefaultDNS {
			if x := s[i]; x.Address != d || x.Tag != TagDNSProxy || len(x.Domains) != 0 || x.SkipFallback || x.FinalQuery {
				t.Fatalf("tunnel server %d: %+v", i, x)
			}
		}
		// The rules are those of the profile: the default stays direct.
		last := c.Routing.Rules[len(c.Routing.Rules)-1]
		if last.OutboundTag != TagDirect || last.Network != "tcp,udp" {
			t.Fatalf("default rule: %+v", last)
		}
	}
}

// The TUN DNS address: DNS over TLS to it is refused, before the LAN rule
// (the address is a private one).
func TestTunDNSBlocksDoT(t *testing.T) {
	for _, split := range []bool{false, true} {
		p := testProfile(t)
		if split {
			p.Routing.Default = profile.ActionDirect
		}
		c, _ := build(t, p, Options{Mode: ModeTUN, TunDNS: "172.19.0.2"})
		r := c.Routing.Rules
		if r[0].Port != "53" || r[1].Port != "853" || strings.Join(r[1].IP, ",") != "172.19.0.2" || r[1].Network != "tcp" ||
			r[1].OutboundTag != TagBlock || r[1].InboundTag[0] != TagTun {
			t.Fatalf("split %v: %+v", split, r[:2])
		}
		lan := -1
		for i, x := range r {
			if len(x.IP) == len(LANCIDRs) {
				lan = i
			}
		}
		if lan < 2 {
			t.Fatalf("LAN rule at %d", lan)
		}
	}
	if _, err := Build(testProfile(t), Options{Mode: ModeTUN, TunDNS: "dns.example"}); err == nil {
		t.Fatal("TUN DNS name accepted")
	}
	// Not a TUN: no such rule.
	c, _ := build(t, testProfile(t), Options{Mode: ModeDial, TunDNS: "172.19.0.2"})
	for _, x := range c.Routing.Rules {
		if x.Port == "853" {
			t.Fatal("853 rule without a TUN")
		}
	}
}

func TestBadOptions(t *testing.T) {
	p := testProfile(t)
	for name, o := range map[string]Options{
		"no listeners": {Mode: ModeProxy},
		"bad port":     {Mode: ModeProxy, SocksListen: "127.0.0.1:99999"},
		"no port":      {Mode: ModeProxy, SocksListen: "127.0.0.1"},
		"bad mode":     {Mode: Mode(7)},
	} {
		if _, err := Build(p, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A large rule (spec 10.1) still renders and loads; this is the
// path whose memory cost matters in the iOS Network Extension.
func TestLargeRouteList(t *testing.T) {
	p := testProfile(t)
	l := profile.Rule{Action: profile.ActionDirect}
	for i := range 20000 {
		l.Domains = append(l.Domains, "d"+strconv.Itoa(i)+".example.com")
	}
	for i := range 5000 {
		l.CIDRs = append(l.CIDRs, "10."+strconv.Itoa(i/256%256)+"."+strconv.Itoa(i%256)+".0/24")
	}
	p.Routing = profile.Routing{Rules: []profile.Rule{l}}
	build(t, p, Options{Mode: ModeTUN})
}

func TestForwardUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"https://1.1.1.1/dns-query":        "1.1.1.1:53",
		"tcp://9.9.9.9:5353":               "9.9.9.9:5353",
		"8.8.8.8":                          "8.8.8.8:53",
		"tcp://[2606:4700:4700::1111]:53":  "2606:4700:4700::1111:53",
		"https://[2001:db8::1]:8443/query": "2001:db8::1:53",
	} {
		h, p := forwardUpstream(in)
		if got := h + ":" + strconv.Itoa(p); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// No list decides where the engine's own traffic goes (docs/M5.md, 17.7):
// whatever a list says about our service names (.invalid), the tunnel's
// DNS address or the DoH resolvers, the service rules come first — DNS
// in the TUN to the engine, DoT to the TUN DNS refused, the DNS client's
// queries by their tags — and the app's own requests to the node go by
// a forced outbound (engine.DialContext, TestDialContextIgnoresRouting).
func TestListsCannotRouteServiceTraffic(t *testing.T) {
	hostile := []string{"domain:invalid", "domain:kvn.invalid", "full:api.kvn.invalid", "domain:cloudflare-dns.com", "domain:dns.google"}
	nets := []string{"1.1.1.1/32", "8.8.8.8/32", "172.19.0.2/32", "0.0.0.0/1", "128.0.0.0/1"}
	for _, action := range []string{profile.ActionDirect, profile.ActionProxy, profile.ActionBlock} {
		p := testProfile(t)
		p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{{Action: action, Domains: hostile, CIDRs: nets}}}
		c, _ := build(t, p, Options{Mode: ModeTUN, TunDNS: "172.19.0.2"})
		r := c.Routing.Rules
		first := -1
		for i, x := range r {
			if len(x.Domain) > 0 && x.Domain[0] == hostile[0] || len(x.IP) > 0 && x.IP[0] == nets[0] {
				first = i
				break
			}
		}
		if first < 0 {
			t.Fatalf("%s: the list's rules are missing", action)
		}
		var dnsHijack, dot, dnsProxy, dnsDirect bool
		for _, x := range r[:first] {
			switch {
			case x.Port == "53" && x.OutboundTag == TagDNSOut:
				dnsHijack = true
			case x.Port == "853" && x.OutboundTag == TagBlock:
				dot = true
			case slicesContain(x.InboundTag, TagDNSProxy) && x.OutboundTag == TagProxy:
				dnsProxy = true
			case slicesContain(x.InboundTag, TagDNSDirect) && x.OutboundTag == TagDirect:
				dnsDirect = true
			}
		}
		if !dnsHijack || !dot || !dnsProxy || !dnsDirect {
			t.Fatalf("%s: service rules before the list: hijack %v, DoT %v, dns-proxy %v, dns-direct %v", action, dnsHijack, dot, dnsProxy, dnsDirect)
		}
		// The DoH upstreams the DNS client uses for the tunnel stay those
		// of the profile, whatever the list says about their addresses.
		if action == profile.ActionProxy && !strings.Contains(fmt.Sprint(c.DNS.Servers), "https://1.1.1.1/dns-query") {
			t.Fatalf("%s: DNS servers %v", action, c.DNS.Servers)
		}
	}
}

func slicesContain(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// In the Apple packet tunnel the engine's sockets leave past the tunnel
// because the system does not route a provider's own traffic into its
// tunnel (docs/M2.md, 7.2), not because of any socket option. The direct
// outbound and the local resolver's queries (direct_dns, through it) must
// take exactly the way the node connection takes: xray's system dialer
// with no interface, mark or dialer proxy of their own (docs/M5.md, 17.9).
func TestDirectDialsLikeTheNode(t *testing.T) {
	p := testProfile(t)
	p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{
		{Action: profile.ActionProxy, Domains: []string{"blocked.example"}},
	}}
	c, raw := build(t, p, Options{Mode: ModeTUN, TunDNS: "172.19.0.2",
		DirectDNS: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}})
	byTag := map[string]int{}
	for i, o := range c.Outbounds {
		byTag[o.Tag] = i
	}
	proxy, direct := c.Outbounds[byTag[TagProxy]], c.Outbounds[byTag[TagDirect]]
	if _, ok := proxy.StreamSettings["sockopt"]; ok {
		t.Fatalf("the node connection has socket options: %+v", proxy.StreamSettings)
	}
	if direct.Protocol != "freedom" || len(direct.Settings) != 0 || len(direct.StreamSettings) != 0 {
		t.Fatalf("direct outbound with settings of its own: %+v", direct)
	}
	for _, w := range []string{`"interface"`, `"mark"`, `"bindAddress"`} {
		if strings.Contains(string(raw), w) {
			t.Fatalf("config binds sockets (%s):\n%s", w, raw)
		}
	}
	// The local resolver's queries go out through the direct outbound.
	found := false
	for _, r := range c.Routing.Rules {
		if len(r.InboundTag) == 1 && r.InboundTag[0] == TagDNSDirect {
			found = r.OutboundTag == TagDirect
			break
		}
	}
	if !found {
		t.Fatalf("dns-direct is not routed to direct: %+v", c.Routing.Rules)
	}
}
