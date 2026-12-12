package vless

import (
	"encoding/json"
	"net/url"
	"testing"

	"kvn/internal/model"
)

func TestLinkRoundTrip(t *testing.T) {
	priv, pub, err := GenerateRealityKey()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := RealityPublicKey(priv); err != nil || p != pub {
		t.Fatalf("public key derivation: %v", err)
	}
	if len(pub) != 43 {
		t.Fatalf("public key %q: want 43 chars of unpadded base64url", pub)
	}
	node := &model.Node{Name: "fi-1", Address: "203.0.113.7", Status: model.NodeActive,
		VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: pub, ShortIDs: []string{"0123456789abcdef", "ab"}}}
	dev := &model.Device{VLESSUUID: "11111111-2222-4333-8444-555555555555"}
	l, err := NewLink(node, dev, "alice phone@fi-1")
	if err != nil {
		t.Fatal(err)
	}
	s := l.String()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "vless" || u.User.Username() != dev.VLESSUUID || u.Host != "203.0.113.7:443" {
		t.Fatalf("bad link %s", s)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"security": "reality", "flow": "xtls-rprx-vision", "type": "tcp", "encryption": "none",
		"sni": "www.example.com", "pbk": pub, "sid": "0123456789abcdef", "fp": "chrome",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	back, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if *back != *l {
		t.Fatalf("round trip: %+v != %+v", back, l)
	}
	// IPv6 hosts are bracketed.
	node.Address = "2001:db8::1"
	l6, _ := NewLink(node, dev, "x")
	if b, err := Parse(l6.String()); err != nil || b.Host != "2001:db8::1" {
		t.Fatalf("ipv6: %v %+v", err, b)
	}
	cfg, err := ClientConfig(back, 1080)
	if err != nil || !json.Valid(cfg) {
		t.Fatalf("client config: %v", err)
	}
	if _, err := Parse("vless://x@h:1?security=tls"); err == nil {
		t.Fatal("non-reality link accepted")
	}
}
