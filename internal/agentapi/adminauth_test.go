package agentapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAdminAuth(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.UnixMilli(time.Now().UnixMilli()) // the header carries milliseconds
	const cluster, from, to = "0123456789abcdef", "1111111111111111", "2222222222222222"
	method := AdminMethod(http.MethodPost, "/v1/records")
	body := []byte(`{"records":[]}`)
	a := NewAdminAuth(method, cluster, from, to, now)
	a.Sign(priv, body)
	got, err := DecodeAdminAuth(a.Encode(), method)
	if err != nil || !got.Verify(pub, body) || !got.Fresh(now) {
		t.Fatalf("round trip: %v", err)
	}
	// Every signed field counts.
	for name, mod := range map[string]func(*AdminAuth){
		"method":  func(x *AdminAuth) { x.Method = AdminMethod(http.MethodGet, "/v1/records") },
		"cluster": func(x *AdminAuth) { x.ClusterID = "fedcba9876543210" },
		"from":    func(x *AdminAuth) { x.From = "3333333333333333" },
		"to":      func(x *AdminAuth) { x.To = "4444444444444444" },
		"time":    func(x *AdminAuth) { x.Time++ },
		"nonce":   func(x *AdminAuth) { x.Nonce = append([]byte{1}, x.Nonce[1:]...) },
	} {
		x := *got
		mod(&x)
		if x.Verify(pub, body) {
			t.Errorf("%s not covered by the signature", name)
		}
	}
	if got.Verify(pub, []byte(`{"records":null}`)) {
		t.Error("body not covered")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if got.Verify(other, body) || got.Verify(nil, body) {
		t.Error("another key verifies")
	}
	// Freshness: ±5 minutes.
	if !got.Fresh(now.Add(AdminMaxClockSkew)) || got.Fresh(now.Add(AdminMaxClockSkew+time.Second)) ||
		!got.Fresh(now.Add(-AdminMaxClockSkew)) || got.Fresh(now.Add(-AdminMaxClockSkew-time.Second)) {
		t.Error("freshness window")
	}
	// Strict shape.
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	var m map[string]any
	json.Unmarshal([]byte(mustJSON(a)), &m)
	m["extra"] = 1
	bad := map[string]string{
		"empty":          "",
		"not base64":     "!!",
		"unknown field":  enc(m),
		"too long":       strings.Repeat("A", 2000),
		"trailing":       base64.RawURLEncoding.EncodeToString([]byte(mustJSON(a) + "{}")),
		"other method":   signedAuth(t, priv, AdminMethod(http.MethodGet, "/v1/info"), cluster, from, to),
		"bad node ID":    signedAuth(t, priv, method, cluster, from, "node"),
		"bad admin ID":   signedAuth(t, priv, method, cluster, "ABCDEF0123456789", to),
		"bad cluster ID": signedAuth(t, priv, method, "x", from, to),
	}
	short := *a
	short.Nonce = short.Nonce[:8]
	bad["short nonce"] = short.Encode()
	nosig := *a
	nosig.Sig = nil
	bad["no signature"] = nosig.Encode()
	for name, h := range bad {
		if _, err := DecodeAdminAuth(h, method); !errors.Is(err, ErrBadAdminAuth) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The signer used by the admin sets the header for the request.
	req, _ := http.NewRequest(http.MethodGet, "http://"+AdminServiceHost+"/v1/status", nil)
	AdminSigner(priv, cluster, from, to, func() time.Time { return now })(req, nil)
	x, err := DecodeAdminAuth(req.Header.Get(HeaderAdminAuth), AdminMethod(http.MethodGet, "/v1/status"))
	if err != nil || !x.Verify(pub, nil) || x.To != to || x.From != from {
		t.Fatalf("signer: %+v %v", x, err)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func signedAuth(t *testing.T, priv ed25519.PrivateKey, method, cluster, from, to string) string {
	t.Helper()
	a := NewAdminAuth(method, cluster, from, to, time.Now())
	a.Sign(priv, nil)
	return a.Encode()
}
