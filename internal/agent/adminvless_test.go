package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// adminCall sends a request to a's admin listener inside VLESS, signed
// with key (nil: auth as given), and returns the status and error code.
func adminCall(t *testing.T, a *Agent, method, path string, auth *agentapi.AdminAuth, key ed25519.PrivateKey, body []byte) (int, string, []byte) {
	t.Helper()
	if key != nil {
		auth.Sign(key, body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if auth != nil {
		req.Header.Set(agentapi.HeaderAdminAuth, auth.Encode())
	}
	rec := httptest.NewRecorder()
	a.AdminVLESSHandler().ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		return rec.Code, "", rec.Body.Bytes()
	}
	var e struct{ Code, Error string }
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body %q: %v", rec.Body.String(), err)
	}
	return rec.Code, e.Code, nil
}

// Who may use the admin API inside VLESS (docs/M3.md, 7.7): only a current
// admin key, for this node and cluster, fresh, once; never on a node that
// is no longer in the cluster.
func TestAdminVLESSAuthentication(t *testing.T) {
	c := newCluster(t, 3, func(o *Options) { o.AdminVLESSAddr = "127.0.0.1:7075" })
	a, b, gone := c.nodes[0], c.nodes[1], c.nodes[2]
	base := c.base(a, b, gone)
	// A second admin, granted, and a third, granted and then revoked.
	second, revoked := newKey(), newKey()
	idOf := func(k ed25519.PrivateKey) string { return string(state.KeyIDOf(k.Public().(ed25519.PublicKey))) }
	adminRec := func(k ed25519.PrivateKey, deleted bool) state.Record {
		rec := state.Record{Kind: state.KindAdmin, ID: idOf(k), Version: c.rep.Clock.Now(), Deleted: deleted,
			Payload: []byte(k.Public().(ed25519.PublicKey))}
		rec.Sign(c.priv)
		if _, err := c.rep.Apply(rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	grant := func(k ed25519.PrivateKey) state.Record { return adminRec(k, false) }
	recs := append(base, grant(second), grant(revoked))
	c.deliver(a, recs...)
	c.deliver(gone, recs...)
	c.deliver(a, adminRec(revoked, true))

	if !hasFeature(a.a, agentapi.FeatureAdminVLESS) {
		t.Fatal("feature admin_vless not announced")
	}
	cluster := c.rep.ClusterID()
	root := c.priv
	rootID := idOf(root)
	now := a.now()
	get := agentapi.AdminMethod(http.MethodGet, "/v1/info")
	auth := func(mod func(*agentapi.AdminAuth)) *agentapi.AdminAuth {
		x := agentapi.NewAdminAuth(get, cluster, rootID, a.id, now)
		if mod != nil {
			mod(x)
		}
		return x
	}
	stranger := newKey()
	otherCluster := idOf(newKey())
	replayed := auth(nil)
	replayed.Sign(root, nil)
	cases := []struct {
		name string
		path string
		auth *agentapi.AdminAuth
		key  ed25519.PrivateKey
		want string // "" ok
	}{
		{"root key", "/v1/info", auth(nil), root, ""},
		{"granted admin", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.From = idOf(second) }), second, ""},
		{"replay, first", "/v1/info", replayed, nil, ""},
		{"replay", "/v1/info", replayed, nil, agentapi.CodeUnauthorized},
		{"revoked admin", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.From = idOf(revoked) }), revoked, agentapi.CodeUnauthorized},
		{"not an admin key", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.From = idOf(stranger) }), stranger, agentapi.CodeUnauthorized},
		{"node key", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.From = b.id }), b.a.Identity().NodeKey, agentapi.CodeUnauthorized},
		{"root's ID, another key", "/v1/info", auth(nil), stranger, agentapi.CodeUnauthorized},
		{"another node", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.To = b.id }), root, agentapi.CodeWrongNode},
		{"other cluster", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.ClusterID = otherCluster }), root, agentapi.CodeWrongCluster},
		{"stale", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.Time = now.Add(-6 * time.Minute).UnixMilli() }), root, agentapi.CodeUnauthorized},
		{"future", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.Time = now.Add(6 * time.Minute).UnixMilli() }), root, agentapi.CodeUnauthorized},
		{"within skew", "/v1/info", auth(func(x *agentapi.AdminAuth) { x.Time = now.Add(-4 * time.Minute).UnixMilli() }), root, ""},
		{"signed for another path", "/v1/status", auth(nil), root, agentapi.CodeBadRequest},
		{"no header", "/v1/info", nil, nil, agentapi.CodeBadRequest},
	}
	for _, tc := range cases {
		_, code, _ := adminCall(t, a.a, http.MethodGet, tc.path, tc.auth, tc.key, nil)
		if code != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, code, tc.want)
		}
	}
	// Garbage in the header.
	req := httptest.NewRequest(http.MethodGet, "/v1/info", nil)
	req.Header.Set(agentapi.HeaderAdminAuth, "!!")
	rec := httptest.NewRecorder()
	a.a.AdminVLESSHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed header: %d", rec.Code)
	}

	// A write: the body is covered by the signature, and the records go
	// through as from the loopback API.
	client := c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)
	body, _ := json.Marshal(agentapi.ApplyRequest{Records: []state.Record{client}})
	post := agentapi.AdminMethod(http.MethodPost, "/v1/records")
	x := agentapi.NewAdminAuth(post, cluster, rootID, a.id, now)
	x.Sign(root, body)
	other, _ := json.Marshal(agentapi.ApplyRequest{Records: []state.Record{}})
	if _, code, _ := adminCall(t, a.a, http.MethodPost, "/v1/records", x, nil, other); code != agentapi.CodeUnauthorized {
		t.Errorf("changed body: %q", code)
	}
	x = agentapi.NewAdminAuth(post, cluster, rootID, a.id, now)
	_, code, out := adminCall(t, a.a, http.MethodPost, "/v1/records", x, root, body)
	var ar agentapi.ApplyResponse
	if code != "" || json.Unmarshal(out, &ar) != nil || ar.Applied != 1 || !has(a, client) {
		t.Fatalf("records through the admin listener: %q %s", code, out)
	}

	// An admin's own nonce budget.
	limited := false
	for range adminNoncesPerKey + 1 {
		if _, code, _ := adminCall(t, a.a, http.MethodGet, "/v1/info", auth(nil), root, nil); code == agentapi.CodeRateLimited {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("no per-admin nonce budget")
	}
	if _, code, _ := adminCall(t, a.a, http.MethodGet, "/v1/info", auth(func(x *agentapi.AdminAuth) { x.From = idOf(second) }), second, nil); code != "" {
		t.Errorf("another admin hit by the first one's budget: %q", code)
	}

	// A removed node refuses every admin, even the root; so does a node
	// that has no node record of its own yet.
	c.deliver(gone, c.sign(model.KindNode, gone.id, model.NodeTombstone{Name: "vps3"}, true))
	toGone := func(x *agentapi.AdminAuth) { x.To = gone.id }
	if _, code, _ := adminCall(t, gone.a, http.MethodGet, "/v1/info", auth(toGone), root, nil); code != agentapi.CodeNodeRemoved {
		t.Errorf("removed node: %q", code)
	}
	if _, code, _ := adminCall(t, gone.a, http.MethodGet, "/v1/info", auth(func(x *agentapi.AdminAuth) { toGone(x); x.From = idOf(stranger) }), stranger, nil); code != agentapi.CodeUnauthorized {
		t.Errorf("removed node, not an admin: %q", code)
	}
	fresh := c.addNode()
	if _, code, _ := adminCall(t, fresh.a, http.MethodGet, "/v1/info", auth(func(x *agentapi.AdminAuth) { x.To = fresh.id }), root, nil); code != agentapi.CodeNodeRemoved {
		t.Errorf("node without its record: %q", code)
	}
	// Without the listener configured, the feature is not announced.
	if hasFeature(fresh.a, agentapi.FeatureAdminVLESS) != true {
		t.Error("the cluster's nodes have the listener configured")
	}
	c2 := newCluster(t, 1, nil)
	if hasFeature(c2.nodes[0].a, agentapi.FeatureAdminVLESS) {
		t.Error("admin_vless announced without a listener")
	}
}
