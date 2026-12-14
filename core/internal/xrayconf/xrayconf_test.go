package xrayconf

import (
	"bytes"
	"encoding/json"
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
		Servers []string `json:"servers"`
		Tag     string   `json:"tag"`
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
	if strings.Join(c.DNS.Servers, " ") != strings.Join(profile.DefaultDNS, " ") {
		t.Fatalf("dns servers: %v", c.DNS.Servers)
	}
	for _, s := range c.DNS.Servers {
		if strings.Contains(s, "+local") || strings.Contains(s, "localhost") {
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

func TestRouteLists(t *testing.T) {
	p := testProfile(t)
	p.Routing = profile.Routing{Mode: profile.RouteOnlyLists, Lists: []profile.RouteList{
		{Name: "blocked-in-ru", Domains: []string{"example.org", ".example.net", "full:a.example.com"}, CIDRs: []string{"198.51.100.0/24"}},
		{Name: "ads", Action: profile.ActionBlock, Domains: []string{"keyword:ads"}},
	}}
	c, _ := build(t, p, Options{Mode: ModeTUN})
	r := c.Routing.Rules
	// dns hijack, dns->proxy, LAN direct, list1 domains, list1 ip, list2, default.
	if len(r) != 7 {
		t.Fatalf("rules: %+v", r)
	}
	if r[2].OutboundTag != TagDirect || len(r[2].IP) != len(LANCIDRs) {
		t.Fatalf("LAN rule: %+v", r[2])
	}
	if strings.Join(r[3].Domain, ",") != "domain:example.org,domain:example.net,full:a.example.com" || r[3].OutboundTag != TagProxy {
		t.Fatalf("list domains: %+v", r[3])
	}
	if r[4].IP[0] != "198.51.100.0/24" || r[4].OutboundTag != TagProxy {
		t.Fatalf("list ip: %+v", r[4])
	}
	if r[5].OutboundTag != TagBlock {
		t.Fatalf("block list: %+v", r[5])
	}
	if r[6].Network != "tcp,udp" || r[6].OutboundTag != TagDirect {
		t.Fatalf("default in only-lists mode must be direct: %+v", r[6])
	}

	f := false
	p.Routing = profile.Routing{BypassLAN: &f}
	c, _ = build(t, p, Options{Mode: ModeProxy, SocksListen: "127.0.0.1:1"})
	last := c.Routing.Rules[len(c.Routing.Rules)-1]
	if len(c.Routing.Rules) != 2 || last.OutboundTag != TagProxy {
		t.Fatalf("rules without LAN bypass: %+v", c.Routing.Rules)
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

// A large route list (spec 10.1) still renders and loads; this is the
// path whose memory cost matters in the iOS Network Extension.
func TestLargeRouteList(t *testing.T) {
	p := testProfile(t)
	l := profile.RouteList{Name: "big"}
	for i := range 20000 {
		l.Domains = append(l.Domains, "d"+strconv.Itoa(i)+".example.com")
	}
	for i := range 5000 {
		l.CIDRs = append(l.CIDRs, "10."+strconv.Itoa(i/256%256)+"."+strconv.Itoa(i%256)+".0/24")
	}
	p.Routing = profile.Routing{Mode: profile.RouteExceptLists, Lists: []profile.RouteList{l}}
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
