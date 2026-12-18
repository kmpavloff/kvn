package profile

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"kvn/internal/model"
	"kvn/internal/vless"
)

const testPub = "SqMqcGYXQIyDgGuUgfOEYzMh3gX5aNTmHhP6eAXyQ0Q"

// Links produced by the server side (internal/vless) must parse to the same
// parameters.
func TestParseKVNLink(t *testing.T) {
	node := &model.Node{Name: "fi-1", Address: "203.0.113.7", Status: model.NodeActive,
		VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: testPub, ShortIDs: []string{"0123456789abcdef"}}}
	dev := &model.Device{VLESSUUID: "11111111-2222-4333-8444-555555555555"}
	l, err := vless.NewLink(node, dev, "alice laptop@fi-1")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseVLESSLink(l.String())
	if err != nil {
		t.Fatal(err)
	}
	v := s.VLESS
	if s.Protocol != ProtocolVLESS || s.Name != "alice laptop@fi-1" || v.Address != "203.0.113.7" || v.Port != 443 ||
		v.UUID != dev.VLESSUUID || v.Flow != FlowVision || v.SNI != "www.example.com" || v.PublicKey != testPub ||
		v.ShortID != "0123456789abcdef" || v.Fingerprint != "chrome" {
		t.Fatalf("parsed %+v %+v", s, v)
	}
	// IPv6 node.
	node.Address = "2001:db8::1"
	l6, _ := vless.NewLink(node, dev, "x")
	if s, err := ParseVLESSLink(l6.String()); err != nil || s.VLESS.Address != "2001:db8::1" {
		t.Fatalf("ipv6: %v", err)
	}
}

func TestParseLinkRejects(t *testing.T) {
	base := "vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=a.com&pbk=" + testPub
	if _, err := ParseVLESSLink(base); err != nil {
		t.Fatalf("base link: %v", err)
	}
	for name, l := range map[string]string{
		"tls":        strings.Replace(base, "security=reality", "security=tls", 1),
		"ws":         strings.Replace(base, "type=tcp", "type=ws", 1),
		"no pbk":     strings.Replace(base, "&pbk="+testPub, "", 1),
		"no sni":     strings.Replace(base, "&sni=a.com", "", 1),
		"bad flow":   strings.Replace(base, "xtls-rprx-vision", "xtls-rprx-direct", 1),
		"bad port":   strings.Replace(base, ":443", ":0", 1),
		"bad uuid":   strings.Replace(base, "11111111-2222-4333-8444-555555555555", "abc", 1),
		"vmess":      strings.Replace(base, "vless://", "vmess://", 1),
		"encryption": base + "&encryption=mlkem768x25519plus",
	} {
		if _, err := ParseVLESSLink(l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProfileJSONRoundTrip(t *testing.T) {
	p, err := FromLinks("vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=reality&flow=xtls-rprx-vision&sni=a.com&pbk=" + testPub + "#n1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.JSON()
	if err != nil {
		t.Fatal(err)
	}
	q, err := Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if q.Name != "n1" || len(q.Servers) != 1 || *q.Servers[0].VLESS != *p.Servers[0].VLESS {
		t.Fatalf("round trip: %s", b)
	}
	if strings.Contains(string(b), `"routing"`) || strings.Contains(string(b), `"dns"`) {
		t.Fatalf("empty sections should be omitted: %s", b)
	}
}

func TestValidate(t *testing.T) {
	good := func() *Profile {
		p, _ := FromLinks("vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=reality&flow=xtls-rprx-vision&sni=a.com&pbk=" + testPub)
		return p
	}
	cases := map[string]func(p *Profile){
		"version":           func(p *Profile) { p.Version = 2 },
		"no servers":        func(p *Profile) { p.Servers = nil },
		"unknown proto":     func(p *Profile) { p.Servers[0].Protocol = "ss" },
		"dns hostname":      func(p *Profile) { p.DNS.Servers = []string{"https://dns.google/dns-query"} },
		"dns local":         func(p *Profile) { p.DNS.Servers = []string{"https+local://1.1.1.1/dns-query"} },
		"dns localhost":     func(p *Profile) { p.DNS.Servers = []string{"localhost"} },
		"bad default":       func(p *Profile) { p.Routing.Default = "block" },
		"bad action":        func(p *Profile) { p.Routing.Rules = []Rule{{Action: "drop"}} },
		"implicit action":   func(p *Profile) { p.Routing.Rules = []Rule{{Domains: []string{"example.com"}}} },
		"bad cidr":          func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, CIDRs: []string{"10.0.0.0/33"}}} },
		"geosite needs dat": func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"geosite:ru"}}} },
		"ext needs dat":     func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"ext:x.dat:ru"}}} },
		"upper case name":   func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"Example.com"}}} },
		"unicode name": func(p *Profile) {
			p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"пример.рф"}}}
		},
		"bad regexp":    func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"regexp:("}}} },
		"empty keyword": func(p *Profile) { p.Routing.Rules = []Rule{{Action: ActionDirect, Domains: []string{"keyword:"}}} },
	}
	for name, mutate := range cases {
		p := good()
		mutate(p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := good()
	p.DNS.Servers = []string{"https://1.1.1.1/dns-query", "tcp://[2606:4700:4700::1111]:53", "8.8.8.8", "tcp://9.9.9.9:53"}
	p.Routing = Routing{Rules: []Rule{{Action: ActionDirect, Domains: []string{"example.ru", "full:a.example.com", "domain:xn--p1ai", "keyword:shop", "regexp:^cdn[0-9]+\\."},
		CIDRs: []string{"198.51.100.0/24", "192.0.2.5", "2001:db8::/32"}}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// AmneziaWG entries are accepted (M4) but not chosen by the engine.
	p.Servers = append([]Server{{Protocol: ProtocolAmneziaWG}}, p.Servers...)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if s, err := p.FirstVLESS(); err != nil || s.Protocol != ProtocolVLESS {
		t.Fatalf("FirstVLESS: %v", err)
	}
}

func TestRoutingDefaults(t *testing.T) {
	if (Routing{}).DefaultAction() != ActionProxy || (Routing{Default: ActionProxy}).DefaultAction() != ActionProxy ||
		(Routing{Default: ActionDirect}).DefaultAction() != ActionDirect {
		t.Error("DefaultAction")
	}
	f := false
	if !(Routing{}).LANBypass() || (Routing{BypassLAN: &f}).LANBypass() {
		t.Error("LANBypass")
	}
	// Without rules and with proxy as the default the engine runs M2.
	if (Routing{}).Split() || (Routing{Default: ActionProxy, BypassLAN: &f}).Split() {
		t.Error("Split without rules")
	}
	if !(Routing{Default: ActionDirect}).Split() || !(Routing{Rules: []Rule{{Action: ActionProxy, Domains: []string{"a.example"}}}}).Split() {
		t.Error("Split with rules or direct default")
	}
}

// The limits of docs/M5.md 6.3 are part of the format.
func TestRoutingLimits(t *testing.T) {
	p, _ := FromLinks("vless://11111111-2222-4333-8444-555555555555@1.2.3.4:443?security=reality&flow=xtls-rprx-vision&sni=a.com&pbk=" + testPub)
	many := func(n int, f func(i int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	name := func(i int) string { return "d" + itoa(i) + ".example.com" }
	cidr := func(i int) string { return "10." + itoa(i>>16&255) + "." + itoa(i>>8&255) + "." + itoa(i&255) + "/32" }
	for _, c := range []struct {
		what  string
		rules []Rule
		ok    bool
	}{
		{"domains at the limit", []Rule{{Action: ActionDirect, Domains: many(MaxDomains-1, name)}, {Action: ActionProxy, Domains: []string{"x.example"}}}, true},
		{"domains over the limit", []Rule{{Action: ActionDirect, Domains: many(MaxDomains, name)}, {Action: ActionProxy, Domains: []string{"x.example"}}}, false},
		{"cidrs at the limit", []Rule{{Action: ActionDirect, CIDRs: many(MaxCIDRs, cidr)}}, true},
		{"cidrs over the limit", []Rule{{Action: ActionDirect, CIDRs: many(MaxCIDRs+1, cidr)}}, false},
		{"keywords at the limit", []Rule{{Action: ActionDirect, Domains: many(MaxKeywords, func(i int) string { return "keyword:k" + itoa(i) })}}, true},
		{"keywords over the limit", []Rule{{Action: ActionDirect, Domains: many(MaxKeywords+1, func(i int) string { return "keyword:k" + itoa(i) })}}, false},
		{"regexps at the limit", []Rule{{Action: ActionDirect, Domains: many(MaxRegexps, func(i int) string { return "regexp:^r" + itoa(i) + "$" })}}, true},
		{"regexps over the limit", []Rule{{Action: ActionDirect, Domains: many(MaxRegexps+1, func(i int) string { return "regexp:^r" + itoa(i) + "$" })}}, false},
	} {
		p.Routing = Routing{Rules: c.rules}
		err := p.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.what, err)
		}
		var le *LimitError
		if err != nil && !errors.As(err, &le) {
			t.Errorf("%s: not a LimitError: %v", c.what, err)
		}
	}
}

func TestParseDirectDNS(t *testing.T) {
	got, err := ParseDirectDNS([]string{"192.0.2.53", "192.0.2.54:5353", "2001:db8::53", "[2001:db8::54]:53"})
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, ap := range got {
		s = append(s, ap.String())
	}
	if strings.Join(s, " ") != "192.0.2.53:53 192.0.2.54:5353 [2001:db8::53]:53 [2001:db8::54]:53" {
		t.Fatalf("parsed %v", s)
	}
	for _, bad := range []string{"dns.example.com", "192.0.2.1:0", "fe80::1%en0", ""} {
		if _, err := ParseDirectDNS([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

var itoa = strconv.Itoa
