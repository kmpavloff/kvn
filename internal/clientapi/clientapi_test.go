package clientapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

var validID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`).MatchString

func TestRequestSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	r := NewRequest(MethodProfile, "0123456789abcdef", "fedcba9876543210", "d-1", now)
	r.Sign(priv)
	if !r.Verify(pub) || r.CheckShape(MethodProfile, validID) != nil || !r.Fresh(now.Add(4*time.Minute)) {
		t.Fatal("good request rejected")
	}
	if r.Fresh(now.Add(6*time.Minute)) || r.Fresh(now.Add(-6*time.Minute)) {
		t.Fatal("stale request fresh")
	}
	// Every signed field matters.
	for name, f := range map[string]func(*Request){
		"method":  func(x *Request) { x.Method = MethodStatus },
		"cluster": func(x *Request) { x.ClusterID = "0123456789abcdee" },
		"node":    func(x *Request) { x.NodeID = "fedcba9876543211" },
		"device":  func(x *Request) { x.DeviceID = "d-2" },
		"time":    func(x *Request) { x.Time++ },
		"nonce":   func(x *Request) { x.Nonce = append([]byte{}, x.Nonce...); x.Nonce[0] ^= 1 },
		"key":     func(x *Request) { x.DeviceKey = pub },
		"token":   func(x *Request) { x.Token = []byte{1} },
	} {
		c := *r
		f(&c)
		if c.Verify(pub) {
			t.Errorf("%s not covered by the signature", name)
		}
	}
	if r.CheckShape(MethodStatus, validID) == nil {
		t.Fatal("method/path mismatch accepted")
	}
	e := NewRequest(MethodEnroll, "0123456789abcdef", "", "d-1", now)
	if e.CheckShape(MethodEnroll, validID) == nil {
		t.Fatal("enroll without key and token accepted")
	}
	e.DeviceKey, e.Token = pub, make([]byte, 16)
	e.Sign(priv)
	if err := e.CheckShape(MethodEnroll, validID); err != nil {
		t.Fatal(err)
	}
}

func TestRootChange(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	root, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	nonce := make([]byte, NonceSize)
	c := SignRootChange(priv, "n1", root, nonce)
	if !c.Verify(pub, nonce) || c.Verify(other, nonce) || c.Verify(pub, make([]byte, 15)) {
		t.Fatal("root change verification")
	}
	c.RootKey = other
	if c.Verify(pub, nonce) {
		t.Fatal("root key not covered")
	}
}

func TestDecodeStrict(t *testing.T) {
	var r Request
	for _, s := range []string{`{"method":"x"} {}`, `{"bogus":1}`, `[]`, ``} {
		if DecodeStrict(strings.NewReader(s), &r) == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if err := DecodeStrict(strings.NewReader(` {"method":"x"} `), &r); err != nil {
		t.Fatal(err)
	}
}
