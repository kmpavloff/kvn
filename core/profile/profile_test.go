package profile

import (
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
		"bad mode":          func(p *Profile) { p.Routing.Mode = "some" },
		"bad action":        func(p *Profile) { p.Routing.Lists = []RouteList{{Action: "drop"}} },
		"bad cidr":          func(p *Profile) { p.Routing.Lists = []RouteList{{CIDRs: []string{"10.0.0.0/33"}}} },
		"geosite needs dat": func(p *Profile) { p.Routing.Lists = []RouteList{{Domains: []string{"geosite:ru"}}} },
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
	p.Routing = Routing{Mode: RouteExceptLists, Lists: []RouteList{{Name: "ru", Domains: []string{"ya.ru", "full:vk.com"}, CIDRs: []string{"77.88.0.0/18", "5.255.255.5"}}}}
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

func TestRoutingActions(t *testing.T) {
	l := RouteList{Name: "x"}
	for _, c := range []struct{ mode, list, def string }{
		{"", ActionProxy, ActionProxy},
		{RouteAll, ActionProxy, ActionProxy},
		{RouteExceptLists, ActionDirect, ActionProxy},
		{RouteOnlyLists, ActionProxy, ActionDirect},
	} {
		r := Routing{Mode: c.mode}
		if r.ListAction(l) != c.list || r.DefaultAction() != c.def {
			t.Errorf("mode %q: list %s default %s", c.mode, r.ListAction(l), r.DefaultAction())
		}
	}
	if (Routing{}).ListAction(RouteList{Action: ActionBlock}) != ActionBlock {
		t.Error("explicit action ignored")
	}
	f := false
	if !(Routing{}).LANBypass() || (Routing{BypassLAN: &f}).LANBypass() {
		t.Error("LANBypass")
	}
}
