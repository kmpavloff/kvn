package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
)

const enrollUUID = "22222222-2222-4222-8222-222222222222"

// inviteSetup applies a cluster with an enrollment user, the node, a
// client and a device with an invite; it returns the device ID and token.
func (h *harness) inviteSetup(expires time.Time) (string, []byte) {
	h.t.Helper()
	tok, hash := model.NewInviteToken()
	dev := device("c-1", h.clock.Now())
	dev.Type = model.DeviceApp
	dev.Invite = &model.Invite{TokenHash: hash, ExpiresAt: expires}
	h.apply(h.nodeRecord(),
		h.sign(model.KindCluster, h.rep.ClusterID(), model.Cluster{Name: "fam", Enrollment: &model.Enrollment{VLESSUUID: enrollUUID}}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", dev, false))
	return "d-1", tok
}

func (h *harness) call(handler http.Handler, path string, body any) (int, []byte) {
	h.t.Helper()
	var b []byte
	switch x := body.(type) {
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(body)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "http://"+clientapi.ServiceAddr+path, bytes.NewReader(b)))
	return rr.Code, rr.Body.Bytes()
}

func (h *harness) enrollReq(deviceID string, token []byte, key ed25519.PrivateKey) *clientapi.Request {
	r := clientapi.NewRequest(clientapi.MethodEnroll, h.rep.ClusterID(), "", deviceID, h.clock.Now())
	r.DeviceKey = key.Public().(ed25519.PublicKey)
	r.Token = token
	r.Sign(key)
	return r
}

func (h *harness) signedReq(method, deviceID string, key ed25519.PrivateKey) *clientapi.Request {
	r := clientapi.NewRequest(method, h.rep.ClusterID(), h.nodeID, deviceID, h.clock.Now())
	r.Sign(key)
	return r
}

func errCode(t *testing.T, body []byte) string {
	t.Helper()
	var e clientapi.Error
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("error body %q: %v", body, err)
	}
	return e.Code
}

func newKey() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k
}

func TestEnrollOneTimeExpiryAndRetry(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	enroll := h.a.EnrollHandler()
	key := newKey()

	// Wrong token, unknown device, device without invite.
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, make([]byte, 16), key)); code != 403 || errCode(t, body) != clientapi.CodeInviteInvalid {
		t.Fatalf("wrong token: %d %s", code, body)
	}
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-nope", tok, key)); code != 403 || errCode(t, body) != clientapi.CodeInviteInvalid {
		t.Fatalf("unknown device: %d %s", code, body)
	}
	h.apply(h.sign(model.KindDevice, "d-static", device("c-1", h.clock.Now()), false))
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-static", tok, key)); code != 403 {
		t.Fatal("device without invite enrolled")
	}
	// A signature by another key than the one presented.
	bad := h.enrollReq(did, tok, key)
	bad.DeviceKey = newKey().Public().(ed25519.PublicKey)
	if code, _ := h.call(enroll, clientapi.PathEnroll, bad); code != 401 {
		t.Fatalf("key without proof of possession: %d", code)
	}

	code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, key))
	if code != 200 {
		t.Fatalf("enroll: %d %s", code, body)
	}
	var p clientapi.Profile
	if err := clientapi.DecodeStrict(bytes.NewReader(body), &p); err != nil {
		t.Fatal(err)
	}
	if p.DeviceID != did || p.NodeID != h.nodeID || p.Status.State != clientapi.StateActive || p.RootChange != nil {
		t.Fatalf("profile: %+v", p)
	}
	// The records verify against the root key and carry the credentials.
	rep := state.NewReplica(h.priv.Public().(ed25519.PublicKey))
	if _, errs := rep.ApplyAll(p.Records); len(errs) > 0 {
		t.Fatalf("records do not verify: %v", errs)
	}
	v, _ := model.NewView(rep)
	adminView, _ := model.NewView(h.rep)
	if v.Devices[did] == nil || v.Devices[did].VLESSUUID != adminView.Devices[did].VLESSUUID ||
		v.Nodes[h.nodeID] == nil || v.Clients["c-1"] == nil || v.Cluster.Enrollment.VLESSUUID != enrollUUID {
		t.Fatalf("view from profile: %+v", v)
	}
	if v.Devices["d-static"] != nil {
		t.Fatal("profile carries another device")
	}
	// The token itself is nowhere in the node's database or the profile.
	if bytes.Contains(body, tok) || dbContains(t, h, tok) {
		t.Fatal("token stored or returned in clear")
	}

	// Second use with another key: rejected.
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, newKey())); code != 403 || errCode(t, body) != clientapi.CodeInviteUsed {
		t.Fatalf("second use: %d %s", code, body)
	}
	// The same app retrying (lost response) within the window: same answer.
	h.clock.Advance(10 * time.Minute)
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 200 {
		t.Fatalf("retry with the same key: %d", code)
	}
	// After the window: rejected, also with the same key.
	h.clock.Advance(10 * time.Minute)
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 403 {
		t.Fatalf("retry after the window: %d", code)
	}
	// The enrollment survives a restart; the admin API reports it.
	h.stop()
	h.start()
	h.tick()
	if code, _ := h.call(h.a.EnrollHandler(), clientapi.PathEnroll, h.enrollReq(did, tok, newKey())); code != 403 {
		t.Fatal("enrollment forgotten after restart")
	}
	if st := h.a.Status().Devices[did]; st.EnrolledAt == nil {
		t.Fatalf("admin status lacks the enrollment: %+v", st)
	}

	// An expired invite.
	tok2, hash2 := model.NewInviteToken()
	d2 := device("c-1", h.clock.Now())
	d2.Invite = &model.Invite{TokenHash: hash2, ExpiresAt: h.clock.Now().Add(time.Hour)}
	h.apply(h.sign(model.KindDevice, "d-2", d2, false))
	h.clock.Advance(time.Hour)
	if code, body := h.call(h.a.EnrollHandler(), clientapi.PathEnroll, h.enrollReq("d-2", tok2, newKey())); code != 403 || errCode(t, body) != clientapi.CodeInviteExpired {
		t.Fatalf("expired: %d %s", code, body)
	}
}

func (f *fakeXray) usersSnapshot() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for k, v := range f.users {
		out[k] = v
	}
	return out
}

func dbContains(t *testing.T, h *harness, needle []byte) bool {
	t.Helper()
	recs, _ := h.st.LoadRecords()
	es, _ := h.st.LoadEnrollments()
	b, _ := json.Marshal([]any{recs, es})
	return bytes.Contains(b, needle) || bytes.Contains(b, []byte(jsonB64(needle)))
}

func jsonB64(b []byte) string { s, _ := json.Marshal(b); return strings.Trim(string(s), `"`) }

func TestEnrollRateLimit(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	enroll := h.a.EnrollHandler()
	for i := 0; i < failPerDevice; i++ {
		if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, make([]byte, 16), newKey())); code != 403 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	// The device's budget is spent: even the right token waits.
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, newKey())); code != 429 || errCode(t, body) != clientapi.CodeRateLimited {
		t.Fatalf("over the limit: %d %s", code, body)
	}
	// Unknown device IDs share one budget, separate from this device's.
	for i := 0; i < failPerDevice; i++ {
		h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-x"+string(rune('a'+i)), tok, newKey()))
	}
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-y", tok, newKey())); code != 429 {
		t.Fatalf("unknown ids not limited: %d", code)
	}
	h.clock.Advance(failWindow)
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, newKey())); code != 200 {
		t.Fatalf("after the window: %d", code)
	}
	// The global budget.
	l := newFailLimiter(10, 3, time.Minute)
	now := time.Now()
	for _, k := range []string{"a", "b", "c"} {
		l.fail(k, now)
	}
	if l.allowed("d", now) || !l.allowed("d", now.Add(time.Minute)) {
		t.Fatal("global limit")
	}
}

func TestSignedRequests(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	key := newKey()
	if code, _ := h.call(h.a.EnrollHandler(), clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 200 {
		t.Fatal("enroll")
	}
	h.tick()
	client := h.a.ClientHandler()

	req := h.signedReq(clientapi.MethodProfile, did, key)
	code, body := h.call(client, clientapi.PathProfile, req)
	if code != 200 {
		t.Fatalf("profile: %d %s", code, body)
	}
	// Replay of the same request.
	if code, _ := h.call(client, clientapi.PathProfile, req); code != 401 {
		t.Fatalf("replay accepted: %d", code)
	}
	// Another key, a stale or future time, another node, a status
	// signature on the profile path, an unenrolled device.
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, newKey())); code != 401 {
		t.Fatal("foreign key accepted")
	}
	for _, d := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		r := clientapi.NewRequest(clientapi.MethodProfile, h.rep.ClusterID(), h.nodeID, did, h.clock.Now().Add(d))
		r.Sign(key)
		if code, _ := h.call(client, clientapi.PathProfile, r); code != 401 {
			t.Fatalf("time off by %s accepted", d)
		}
	}
	r := clientapi.NewRequest(clientapi.MethodProfile, h.rep.ClusterID(), "0123456789abcdef", did, h.clock.Now())
	r.Sign(key)
	if code, body := h.call(client, clientapi.PathProfile, r); code != 400 || errCode(t, body) != clientapi.CodeWrongNode {
		t.Fatal("other node accepted")
	}
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodStatus, did, key)); code != 400 {
		t.Fatal("status signature accepted for profile")
	}
	h.apply(h.sign(model.KindDevice, "d-static", device("c-1", h.clock.Now()), false))
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, "d-static", key)); code != 401 {
		t.Fatal("unenrolled device served")
	}
	// Strict input: unknown fields, trailing data, oversized body.
	good, _ := json.Marshal(h.signedReq(clientapi.MethodProfile, did, key))
	extra := append(bytes.TrimSuffix(good, []byte("}")), []byte(`,"x":1}`)...)
	for name, b := range map[string][]byte{
		"unknown field": extra,
		"trailing":      append(append([]byte{}, good...), []byte(`{}`)...),
		"huge":          append(bytes.Repeat([]byte(" "), clientapi.MaxRequestBody), good...),
		"not json":      []byte("GET / HTTP/1.0"),
	} {
		if code, _ := h.call(client, clientapi.PathProfile, b); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}

	// Status works on both listeners and never carries credentials.
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientPaused}, false))
	h.tick()
	for _, hd := range []http.Handler{h.a.EnrollHandler(), client} {
		code, body := h.call(hd, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, key))
		var st clientapi.StatusResponse
		if code != 200 || clientapi.DecodeStrict(bytes.NewReader(body), &st) != nil ||
			st.Status != (clientapi.Status{State: clientapi.StatePaused, Reason: clientapi.ReasonClientPaused}) {
			t.Fatalf("status while paused: %d %s", code, body)
		}
		if bytes.Contains(body, []byte("vless")) || bytes.Contains(body, []byte("records")) {
			t.Fatalf("status leaks: %s", body)
		}
	}
	h.apply(h.sign(model.KindDevice, did, nil, true))
	h.tick()
	_, body = h.call(h.a.EnrollHandler(), clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, key))
	if !strings.Contains(string(body), `"device_revoked"`) {
		t.Fatalf("status after revocation: %s", body)
	}
	// A profile for a revoked device has no device record.
	_, body = h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, key))
	var p clientapi.Profile
	json.Unmarshal(body, &p)
	for _, r := range p.Records {
		if r.Kind == model.KindDevice && !r.Deleted {
			t.Fatalf("revoked device's profile carries credentials: %+v", r)
		}
	}
}

// Each listener has only its own methods; admin methods exist on neither.
func TestClientMuxesSeparate(t *testing.T) {
	h := newHarness(t)
	enroll, client, admin := h.a.EnrollHandler(), h.a.ClientHandler(), h.a.Handler()
	probe := func(hd http.Handler, method, path string) int {
		rr := httptest.NewRecorder()
		hd.ServeHTTP(rr, httptest.NewRequest(method, "http://x"+path, strings.NewReader("{}")))
		return rr.Code
	}
	adminPaths := [][2]string{{"GET", "/v1/info"}, {"GET", "/v1/health"}, {"POST", "/v1/records"}, {"POST", "/v1/sync"},
		{"GET", "/v1/usage"}, {"GET", "/v1/status"}}
	for _, hd := range []http.Handler{enroll, client} {
		for _, p := range adminPaths {
			if c := probe(hd, p[0], p[1]); c != 404 && c != 405 {
				t.Errorf("admin %s %s on a client listener: %d", p[0], p[1], c)
			}
		}
	}
	if c := probe(enroll, "POST", clientapi.PathProfile); c != 404 {
		t.Errorf("profile on the enrollment listener: %d", c)
	}
	if c := probe(client, "POST", clientapi.PathEnroll); c != 404 {
		t.Errorf("enroll on the device listener: %d", c)
	}
	for _, p := range []string{clientapi.PathEnroll, clientapi.PathProfile} {
		if c := probe(admin, "POST", p); c != 404 {
			t.Errorf("client method %s on the admin API: %d", p, c)
		}
	}
	if c := probe(enroll, "GET", clientapi.PathStatus); c != 405 {
		t.Errorf("GET status: %d", c)
	}
}

// The enrollment user is loaded into xray with the devices but is not
// accounted as a device.
func TestEnrollmentUserInXray(t *testing.T) {
	h := newHarness(t)
	h.inviteSetup(h.clock.Now().Add(time.Hour))
	h.tick()
	if h.xr.usersSnapshot()[model.EnrollmentUserID] != enrollUUID {
		t.Fatalf("enrollment user not loaded: %v", h.xr.usersSnapshot())
	}
	h.xr.traffic(model.EnrollmentUserID, 10, 10)
	h.clock.Advance(10 * time.Second)
	h.tick()
	if h.total(model.EnrollmentUserID) != 0 {
		t.Fatal("enrollment user's traffic accounted")
	}
	if h.xr.restarts != 1 {
		t.Fatalf("restarts = %d (traffic of the enrollment user must not look like a cut device)", h.xr.restarts)
	}
	// A device record with the reserved ID is refused.
	resp := h.a.Apply([]state.Record{h.sign(model.KindDevice, model.EnrollmentUserID, device("c-1", h.clock.Now()), false)})
	if len(resp.Rejected) != 1 {
		t.Fatalf("device with the reserved id: %+v", resp)
	}
}

// After root recovery the node announces its new root, signed with its
// node key and bound to the request nonce, to an app that still names the
// old cluster; the enrollment and the device keep working.
func TestRootChangeAnnounced(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	key := newKey()
	if code, _ := h.call(h.a.EnrollHandler(), clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 200 {
		t.Fatal("enroll")
	}
	oldCID := h.rep.ClusterID()
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	recs := rerootRecords(t, h.a.Replica(), newPriv)
	h.stop()
	st, err := store.Open(filepath.Join(h.dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Reroot(st, filepath.Join(h.dir, "bak"), RerootRequest{RootKey: newPub, Records: recs}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.start()
	h.tick()

	req := clientapi.NewRequest(clientapi.MethodProfile, oldCID, h.nodeID, did, h.clock.Now())
	req.Sign(key)
	code, body := h.call(h.a.ClientHandler(), clientapi.PathProfile, req)
	if code != 200 {
		t.Fatalf("profile after re-root: %d %s", code, body)
	}
	var p clientapi.Profile
	json.Unmarshal(body, &p)
	nodeKey := h.a.Identity().NodeKey.Public().(ed25519.PublicKey)
	if p.RootChange == nil || !bytes.Equal(p.RootChange.RootKey, newPub) || !p.RootChange.Verify(nodeKey, req.Nonce) {
		t.Fatalf("root change: %+v", p.RootChange)
	}
	if p.RootChange.Verify(nodeKey, make([]byte, clientapi.NonceSize)) {
		t.Fatal("root change verifies for another request")
	}
	rep := state.NewReplica(newPub)
	if _, errs := rep.ApplyAll(p.Records); len(errs) > 0 {
		t.Fatalf("records under the new root: %v", errs)
	}
	// Asking with the current cluster ID: no announcement.
	req = clientapi.NewRequest(clientapi.MethodProfile, rep.ClusterID(), h.nodeID, did, h.clock.Now())
	req.Sign(key)
	_, body = h.call(h.a.ClientHandler(), clientapi.PathProfile, req)
	p = clientapi.Profile{}
	json.Unmarshal(body, &p)
	if p.RootChange != nil {
		t.Fatal("root change announced to an up-to-date app")
	}
}
