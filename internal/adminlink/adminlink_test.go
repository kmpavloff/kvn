package adminlink

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"kvn/internal/invite"
	"kvn/internal/state"
)

func randKey() ed25519.PublicKey {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return pub
}

func node(t testing.TB) Node {
	pbk := make([]byte, 32)
	rand.Read(pbk)
	return Node{ID: string(state.KeyIDOf(randKey())), Node: invite.Node{Address: "203.0.113.10", Port: 443,
		PublicKey: base64.RawURLEncoding.EncodeToString(pbk), ShortID: "0123456789abcdef", SNI: "www.microsoft.com"}}
}

func sampleInvite(t testing.TB) *Invite {
	return &Invite{RootKey: randKey(), PairingID: NewPairingID(), Secret: NewSecret(),
		ExpiresAt: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC), SSH: true, ClusterName: "fam",
		PeerUUID: "6f1c0e4a-1b2c-4d3e-8f40-5a6b7c8d9e0f", Nodes: []Node{node(t)}}
}

func sampleRequest(t testing.TB, secret []byte) *Request {
	r := &Request{ClusterID: string(state.KeyIDOf(randKey())), PairingID: NewPairingID(), AdminKey: randKey(),
		Platform: PlatformMacOS, Name: "Мак"}
	if err := r.Seal(secret); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestInviteRoundTrip(t *testing.T) {
	inv := sampleInvite(t)
	// The QR sizes of docs/ADMINS.md 3.2, IPv4 and a 17-character SNI: a
	// QR code of version 9, 11 and 13 at level L holds 230, 321 (here up
	// to version 12, 367) and 458 bytes.
	for n, max := range map[int]int{1: 230, 2: 367, 3: 458} {
		inv.Nodes = inv.Nodes[:0]
		for range n {
			inv.Nodes = append(inv.Nodes, node(t))
		}
		s, err := inv.Encode()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("admin invite with %d node(s): %d chars", n, len(s))
		if len(s) > max {
			t.Errorf("%d nodes: %d chars, want at most %d", n, len(s), max)
		}
		got, err := ParseInvite(" " + s + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, inv) {
			t.Fatalf("round trip:\n got %+v\nwant %+v", got, inv)
		}
	}
	if inv.ClusterID() != string(state.KeyIDOf(inv.RootKey)) {
		t.Fatal("cluster id")
	}
	// Other values: no SSH, names, IPv6 and a host name, other fingerprint.
	inv.SSH, inv.ClusterName, inv.DeviceName = false, "", "Телефон Кати"
	inv.Nodes[1].Address, inv.Nodes[1].Fingerprint, inv.Nodes[1].ShortID = "2001:db8::1", "firefox", ""
	inv.Nodes[2].Address = "vpn.example.org"
	s, err := inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseInvite(s); err != nil || !reflect.DeepEqual(got, inv) {
		t.Fatalf("round trip: %v\n got %+v\nwant %+v", err, got, inv)
	}
}

func TestRequestRoundTrip(t *testing.T) {
	secret := NewSecret()
	r := sampleRequest(t, secret)
	s, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("request: %d chars", len(s))
	if len(s) > 200 {
		t.Errorf("request is %d chars", len(s))
	}
	got, err := ParseRequest("\t" + s + " ")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, r) || !got.Verify(secret) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, r)
	}
	// With an SSH key, the longest name, every platform.
	r.SSHKey, r.Name = randKey(), strings.Repeat("я", 16)
	for _, p := range []string{PlatformAndroid, PlatformMacOS, PlatformCLI} {
		r.Platform = p
		if err := r.Seal(secret); err != nil {
			t.Fatal(err)
		}
		s, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseRequest(s); err != nil || !reflect.DeepEqual(got, r) || !got.Verify(secret) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if r.KeyID() != string(state.KeyIDOf(r.AdminKey)) || len(r.Fingerprint()) != 19 {
		t.Fatal("key id or fingerprint")
	}
	unsealed := &Request{ClusterID: r.ClusterID, PairingID: r.PairingID, AdminKey: r.AdminKey, Platform: PlatformCLI, Name: "x"}
	if _, err := unsealed.Encode(); err == nil {
		t.Fatal("an unsealed request encoded")
	}
}

// The authenticity code covers every field: changing any byte of the
// request (or using another secret) fails Verify.
func TestRequestCodeCoversEveryField(t *testing.T) {
	secret := NewSecret()
	r := sampleRequest(t, secret)
	r.SSHKey = randKey()
	if err := r.Seal(secret); err != nil {
		t.Fatal(err)
	}
	s, _ := r.Encode()
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, RequestPrefix))
	body := len(raw) - MACSize
	checked := 0
	for i := 1; i < body; i++ { // byte 0 is the version
		for _, bit := range []byte{0x01, 0x80} {
			b := append([]byte{}, raw...)
			b[i] ^= bit
			got, err := ParseRequest(RequestPrefix + base64.RawURLEncoding.EncodeToString(b))
			if err != nil {
				continue // no longer a valid request at all
			}
			checked++
			if got.Verify(secret) {
				t.Fatalf("byte %d bit %#x changed and the code still verifies", i, bit)
			}
		}
	}
	if checked < body {
		t.Fatalf("only %d of %d mutations parsed", checked, 2*(body-1))
	}
	if r.Verify(NewSecret()) || r.Verify(secret[:15]) {
		t.Fatal("verifies with another secret")
	}
	// Field by field, as values.
	for name, f := range map[string]func(*Request){
		"cluster":  func(r *Request) { r.ClusterID = string(state.KeyIDOf(randKey())) },
		"pairing":  func(r *Request) { r.PairingID = NewPairingID() },
		"key":      func(r *Request) { r.AdminKey = randKey() },
		"ssh":      func(r *Request) { r.SSHKey = randKey() },
		"no ssh":   func(r *Request) { r.SSHKey = nil },
		"platform": func(r *Request) { r.Platform = PlatformCLI },
		"name":     func(r *Request) { r.Name = "Mac" },
	} {
		x := *r
		f(&x)
		if x.Verify(secret) {
			t.Errorf("%s changed and the code still verifies", name)
		}
	}
}

func TestFingerprint(t *testing.T) {
	if got := Fingerprint("a1b2c3d4e5f60718"); got != "a1b2 c3d4 e5f6 0718" {
		t.Fatal(got)
	}
	if got := Fingerprint("xyz"); got != "xyz" {
		t.Fatal(got)
	}
}

func TestNames(t *testing.T) {
	for s, want := range map[string]bool{
		"Мак": true, "phone 2": true, strings.Repeat("a", 32): true,
		"": false, " x": false, "x ": false, strings.Repeat("a", 33): false, "a\nb": false,
		"a‮b":  false, // right-to-left override
		"\xff": false,
	} {
		if ValidName(s) != want {
			t.Errorf("ValidName(%q) = %v", s, !want)
		}
	}
	for in, want := range map[string]string{
		"  fam  ":                     "fam",
		"a‮b\tc":                      "abc",
		strings.Repeat("я", 20):       strings.Repeat("я", 16),
		strings.Repeat("a", 31) + "я": strings.Repeat("a", 31),
	} {
		if got := CleanName(in); got != want || !validText(got) {
			t.Errorf("CleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRejects(t *testing.T) {
	good, err := sampleInvite(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, InvitePrefix))
	enc := func(b []byte) string { return InvitePrefix + base64.RawURLEncoding.EncodeToString(b) }
	mut := func(f func(b []byte) []byte) string { return enc(f(append([]byte{}, raw...))) }
	// version, root, pairing, secret, expiry: the rights byte.
	rights := 1 + 32 + 4 + 16 + 4
	for name, s := range map[string]string{
		"empty":          "",
		"device invite":  "kvn://i/" + strings.TrimPrefix(good, InvitePrefix),
		"request prefix": RequestPrefix + strings.TrimPrefix(good, InvitePrefix),
		"padding":        good + "=",
		"trailing":       mut(func(b []byte) []byte { return append(b, 0) }),
		"truncated":      mut(func(b []byte) []byte { return b[:len(b)-1] }),
		"version 2":      mut(func(b []byte) []byte { b[0] = 2; return b }),
		"rights":         mut(func(b []byte) []byte { b[rights] = 2; return b }),
		"name control":   mut(func(b []byte) []byte { b[rights+2] = '\n'; return b }), // cluster name "fam"
		"zero expiry": mut(func(b []byte) []byte {
			copy(b[1+32+4+16:], []byte{0, 0, 0, 0})
			return b
		}),
		"too long": InvitePrefix + strings.Repeat("A", MaxLinkLen),
	} {
		if _, err := ParseInvite(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, f := range map[string]func(*Invite){
		"no nodes":    func(i *Invite) { i.Nodes = nil },
		"4 nodes":     func(i *Invite) { i.Nodes = append(i.Nodes, i.Nodes[0], i.Nodes[0], i.Nodes[0]) },
		"bad node id": func(i *Invite) { i.Nodes[0].ID = "ABCDEF0123456789" },
		"bad host":    func(i *Invite) { i.Nodes[0].Address = "a b" },
		"chrome":      func(i *Invite) { i.Nodes[0].Fingerprint = "chrome" },
		"bad uuid":    func(i *Invite) { i.PeerUUID = "x" },
		"secret":      func(i *Invite) { i.Secret = i.Secret[:8] },
		"pairing id":  func(i *Invite) { i.PairingID = "0102" },
		"nanos":       func(i *Invite) { i.ExpiresAt = i.ExpiresAt.Add(1) },
		"long name":   func(i *Invite) { i.DeviceName = strings.Repeat("x", 33) },
	} {
		inv := sampleInvite(t)
		f(inv)
		if _, err := inv.Encode(); err == nil {
			t.Errorf("Encode accepted %s", name)
		}
	}

	secret := NewSecret()
	r := sampleRequest(t, secret)
	good, _ = r.Encode()
	raw, _ = base64.RawURLEncoding.DecodeString(strings.TrimPrefix(good, RequestPrefix))
	enc = func(b []byte) string { return RequestPrefix + base64.RawURLEncoding.EncodeToString(b) }
	flag := 1 + 8 + 4 + 32
	for name, s := range map[string]string{
		"invite prefix": InvitePrefix + strings.TrimPrefix(good, RequestPrefix),
		"trailing":      enc(append(append([]byte{}, raw...), 0)),
		"no mac":        enc(raw[:len(raw)-MACSize]),
		"ssh flag 2":    enc(func() []byte { b := append([]byte{}, raw...); b[flag] = 2; return b }()),
		"platform 0":    enc(func() []byte { b := append([]byte{}, raw...); b[flag+1] = 0; return b }()),
		"platform 9":    enc(func() []byte { b := append([]byte{}, raw...); b[flag+1] = 9; return b }()),
		"empty name": enc(func() []byte {
			b := append([]byte{}, raw[:flag+2]...)
			b = append(b, 0)
			return append(b, raw[len(raw)-MACSize:]...)
		}()),
	} {
		if _, err := ParseRequest(s); err == nil {
			t.Errorf("request %s: accepted", name)
		}
	}
	for name, f := range map[string]func(*Request){
		"platform":  func(r *Request) { r.Platform = "ios" },
		"name":      func(r *Request) { r.Name = "" },
		"cluster":   func(r *Request) { r.ClusterID = "x" },
		"short key": func(r *Request) { r.AdminKey = r.AdminKey[:31] },
		"ssh key":   func(r *Request) { r.SSHKey = make([]byte, 31) },
	} {
		x := *r
		f(&x)
		if x.Seal(secret) == nil {
			t.Errorf("Seal accepted %s", name)
		}
	}
}

// FuzzParseInvite: ParseInvite never panics, and whatever it accepts
// re-encodes to exactly the same link.
func FuzzParseInvite(f *testing.F) {
	inv := sampleInvite(f)
	s, _ := inv.Encode()
	f.Add(s)
	inv.Nodes = append(inv.Nodes, node(f), node(f))
	inv.SSH, inv.DeviceName = false, "phone"
	s, _ = inv.Encode()
	f.Add(s)
	f.Add(InvitePrefix + "AQ")
	f.Add(InvitePrefix)
	f.Fuzz(func(t *testing.T, link string) {
		inv, err := ParseInvite(link)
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

// FuzzParseRequest: the same for requests; a parsed request re-encodes
// byte for byte, its code included.
func FuzzParseRequest(f *testing.F) {
	secret := NewSecret()
	r := sampleRequest(f, secret)
	s, _ := r.Encode()
	f.Add(s)
	r.SSHKey = randKey()
	r.Seal(secret)
	s, _ = r.Encode()
	f.Add(s)
	f.Add(RequestPrefix + "AQ")
	f.Fuzz(func(t *testing.T, link string) {
		r, err := ParseRequest(link)
		if err != nil {
			return
		}
		out, err := r.Encode()
		if err != nil {
			t.Fatalf("parsed request does not encode: %v", err)
		}
		if out != strings.TrimSpace(link) {
			t.Fatalf("non-canonical request accepted:\n in %q\nout %q", link, out)
		}
	})
}
