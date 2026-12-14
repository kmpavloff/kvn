package invite

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sample(t testing.TB) *Invite {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pbk := make([]byte, 32)
	rand.Read(pbk)
	tok := make([]byte, 16)
	rand.Read(tok)
	return &Invite{
		RootKey:    pub,
		EnrollUUID: "6f1c0e4a-1b2c-4d3e-8f40-5a6b7c8d9e0f",
		DeviceID:   "d-0123456789ab",
		Token:      tok,
		ExpiresAt:  time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC),
		Nodes: []Node{{Address: "203.0.113.10", Port: 443, PublicKey: base64.RawURLEncoding.EncodeToString(pbk),
			ShortID: "0123456789abcdef", SNI: "www.microsoft.com"}},
	}
}

func TestRoundTrip(t *testing.T) {
	inv := sample(t)
	s, err := inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("typical link (1 node, IPv4, sni www.microsoft.com): %d chars", len(s))
	if len(s) > 240 {
		t.Errorf("link is %d chars; keep it QR-friendly", len(s))
	}
	got, err := Parse("  " + s + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, inv) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, inv)
	}
	if got.ClusterID() != inv.ClusterID() || len(got.ClusterID()) != 16 {
		t.Fatal("cluster id")
	}
	// Two nodes, a hostname, IPv6, empty short id, other fingerprint.
	inv.Nodes = append(inv.Nodes, Node{Address: "2001:db8::1", Port: 8443, PublicKey: inv.Nodes[0].PublicKey,
		SNI: "example.com", Fingerprint: "firefox"}, Node{Address: "vpn.example.org", Port: 1, PublicKey: inv.Nodes[0].PublicKey, SNI: "a.b"})
	s, err = inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err = Parse(s); err != nil || !reflect.DeepEqual(got, inv) {
		t.Fatalf("round trip with 3 nodes: %v", err)
	}
	if got.Nodes[0].FingerprintOrDefault() != "chrome" || got.Nodes[1].FingerprintOrDefault() != "firefox" {
		t.Fatal("fingerprint default")
	}
}

func TestRejects(t *testing.T) {
	good, err := sample(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, Prefix))
	enc := func(b []byte) string { return Prefix + base64.RawURLEncoding.EncodeToString(b) }
	mut := func(f func(b []byte) []byte) string {
		return enc(f(append([]byte{}, raw...)))
	}
	cases := map[string]string{
		"empty":        "",
		"other scheme": "vless://x",
		"no payload":   Prefix,
		"padding":      good + "=",
		"std base64":   Prefix + base64.StdEncoding.EncodeToString(raw),
		"trailing":     mut(func(b []byte) []byte { return append(b, 0) }),
		"truncated":    mut(func(b []byte) []byte { return b[:len(b)-1] }),
		"version 2":    mut(func(b []byte) []byte { b[0] = 2; return b }),
		"short token": mut(func(b []byte) []byte {
			b[1+32+16] = 8 // claims an 8-byte token
			return b
		}),
		"zero nodes": mut(func(b []byte) []byte {
			// version, root, uuid, token, expiry, device id, then count.
			i := 1 + 32 + 16 + 1 + 16 + 4
			i += 1 + int(b[i])
			b[i] = 0
			return b[:i+1]
		}),
		"too long": Prefix + strings.Repeat("A", MaxLinkLen),
	}
	for name, s := range cases {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Bad field values are refused by Encode as well.
	for name, f := range map[string]func(*Invite){
		"bad host":     func(i *Invite) { i.Nodes[0].Address = "a b" },
		"zone":         func(i *Invite) { i.Nodes[0].Address = "fe80::1%eth0" },
		"non-canon ip": func(i *Invite) { i.Nodes[0].Address = "2001:DB8::1" },
		"port 0":       func(i *Invite) { i.Nodes[0].Port = 0 },
		"bad sid":      func(i *Invite) { i.Nodes[0].ShortID = "ABC" },
		"long sid":     func(i *Invite) { i.Nodes[0].ShortID = "00112233445566778899" },
		"bad pbk":      func(i *Invite) { i.Nodes[0].PublicKey = "xyz" },
		"chrome":       func(i *Invite) { i.Nodes[0].Fingerprint = "chrome" },
		"bad id":       func(i *Invite) { i.DeviceID = "d 1" },
		"nanos":        func(i *Invite) { i.ExpiresAt = i.ExpiresAt.Add(1) },
		"short token":  func(i *Invite) { i.Token = i.Token[:15] },
		"bad uuid":     func(i *Invite) { i.EnrollUUID = "6F1C0E4A-1B2C-4D3E-8F40-5A6B7C8D9E0F" },
		"no nodes":     func(i *Invite) { i.Nodes = nil },
	} {
		inv := sample(t)
		f(inv)
		if _, err := inv.Encode(); err == nil {
			t.Errorf("Encode accepted %s", name)
		}
	}
}

// FuzzParse: Parse never panics, and whatever it accepts re-encodes to
// exactly the same link (one canonical encoding per invite).
func FuzzParse(f *testing.F) {
	s, _ := sample(f).Encode()
	f.Add(s)
	f.Add(Prefix + "AQ")
	f.Add("kvn://i/")
	f.Fuzz(func(t *testing.T, link string) {
		inv, err := Parse(link)
		if err != nil {
			return
		}
		out, err := inv.Encode()
		if err != nil {
			t.Fatalf("parsed invite does not encode: %v", err)
		}
		if out != strings.TrimSpace(link) {
			t.Fatalf("non-canonical link accepted:\n in %q\nout %q", link, out)
		}
	})
}
