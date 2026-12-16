package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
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
	obs, _ := h.st.LoadEnrollObs()
	b, _ := json.Marshal([]any{recs, es, obs})
	return bytes.Contains(b, needle) || bytes.Contains(b, []byte(jsonB64(needle)))
}

func jsonB64(b []byte) string { s, _ := json.Marshal(b); return strings.Trim(string(s), `"`) }

// Failed enrollments of others never block a valid token (docs/M2.md,
// 3.3): neither floods with unknown device IDs nor wrong tokens aimed at
// the real device ID; nothing about them is kept but bounded log counters.
func TestEnrollFailuresDoNotBlock(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	var logs bytes.Buffer
	h.a.opt.Log = slog.New(slog.NewTextHandler(&logs, nil))
	enroll := h.a.EnrollHandler()
	key := newKey()
	bad := make([]byte, 16)
	for i := 0; i < 500; i++ {
		// Unknown IDs (a new one each time) and the real one, wrong token.
		for _, id := range []string{fmt.Sprintf("d-x%d", i), did} {
			if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(id, bad, key)); code != 403 || errCode(t, body) != clientapi.CodeInviteInvalid {
				t.Fatalf("attempt %d on %s: %d %s", i, id, code, body)
			}
		}
	}
	// No state per unknown ID: the log counters hold the device and "?".
	if n := len(h.a.cs.rejects.keys); n != 2 {
		t.Fatalf("reject log keys: %d", n)
	}
	if n := h.a.cs.nonces.total; n != 0 {
		t.Fatalf("failed attempts entered the replay cache: %d", n)
	}
	// Bounded log: one line per key in the window.
	if n := strings.Count(logs.String(), "enrollment rejected"); n != 2 {
		t.Fatalf("logged %d rejections:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "d-x1") {
		t.Fatal("unknown device IDs are logged")
	}
	// The valid token right away.
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 200 {
		t.Fatalf("valid token after a flood of failures: %d %s", code, body)
	}
	// The next window starts with a summary of what was left out.
	h.clock.Advance(rejectLogWindow)
	h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-y", bad, key))
	if !strings.Contains(logs.String(), "not logged individually") || !strings.Contains(logs.String(), "count=998") {
		t.Fatalf("no summary:\n%s", logs.String())
	}
}

// The replay cache has a budget per device key: one device exhausting its
// own budget does not affect another device.
func TestNonceBudgetPerKey(t *testing.T) {
	c := newNonceCache(3, 5)
	now := time.Now()
	req := func() *clientapi.Request { return clientapi.NewRequest(clientapi.MethodStatus, "", "", "d-1", now) }
	add := func(key string, r *clientapi.Request, now time.Time) nonceResult {
		return c.add(key, r.Nonce, r.Time, now)
	}
	r := req()
	if add("a", r, now) != nonceOK || add("a", r, now) != nonceReplay {
		t.Fatal("replay")
	}
	add("a", req(), now)
	add("a", req(), now)
	if add("a", req(), now) != nonceFull {
		t.Fatal("per-key budget")
	}
	if add("b", req(), now) != nonceOK || add("b", req(), now) != nonceOK {
		t.Fatal("another key hit by the first one's budget")
	}
	// The global bound (memory) holds too.
	if add("c", req(), now) != nonceFull {
		t.Fatal("global bound")
	}
	// Entries leave with the window.
	later := now.Add(clientapi.MaxClockSkew + 2*time.Second)
	if add("a", clientapi.NewRequest(clientapi.MethodStatus, "", "", "d-1", later), later) != nonceOK || c.total != 1 || len(c.m) != 1 {
		t.Fatalf("expired entries kept: total %d keys %d", c.total, len(c.m))
	}
}

// A signed device floods status calls: it is limited, other devices are not.
func TestSignedFloodLimitedPerDevice(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	tok2, hash2 := model.NewInviteToken()
	d2 := device("c-1", h.clock.Now())
	d2.Invite = &model.Invite{TokenHash: hash2, ExpiresAt: h.clock.Now().Add(time.Hour)}
	h.apply(h.sign(model.KindDevice, "d-2", d2, false))
	k1, k2 := newKey(), newKey()
	enroll := h.a.EnrollHandler()
	h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, k1))
	h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-2", tok2, k2))
	for i := 0; i < noncesPerKey; i++ {
		if code, _ := h.call(enroll, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, k1)); code != 200 {
			t.Fatalf("status %d: %d", i, code)
		}
	}
	if code, body := h.call(enroll, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, k1)); code != 429 || errCode(t, body) != clientapi.CodeRateLimited {
		t.Fatalf("flood not limited: %d %s", code, body)
	}
	if code, _ := h.call(enroll, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, "d-2", k2)); code != 200 {
		t.Fatalf("another device limited: %d", code)
	}
	h.clock.Advance(clientapi.MaxClockSkew + 2*time.Second)
	if code, _ := h.call(enroll, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, k1)); code != 200 {
		t.Fatalf("after the window: %d", code)
	}
}

// Reset (a new invite with a new credential for an enrolled device): the
// new installation enrolls and takes over; the old one is told why it lost
// access and gets no credentials; the device keeps its usage.
func TestReenrollAfterReset(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	enroll, client := h.a.EnrollHandler(), h.a.ClientHandler()
	oldKey := newKey()
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, oldKey)); code != 200 {
		t.Fatal("enroll")
	}
	h.tick()
	h.xr.traffic(did, 100, 1000)
	h.clock.Advance(10 * time.Second)
	h.tick()
	// Idle since long before the reset: a removal alone would not restart.
	h.clock.Advance(10 * time.Minute)
	h.tick()
	restarts := h.xr.restarts

	// The admin resets the device: new token, new credential.
	rec, _ := h.rep.Get(model.KindDevice, did)
	var dev model.Device
	json.Unmarshal(rec.Payload, &dev)
	oldUUID := dev.VLESSUUID
	tok2, hash2 := model.NewInviteToken()
	dev.VLESSUUID = model.NewUUID()
	dev.Invite = &model.Invite{TokenHash: hash2, ExpiresAt: h.clock.Now().Add(72 * time.Hour)}
	h.apply(h.sign(model.KindDevice, did, dev, false))
	h.tick()
	if got := h.xr.usersSnapshot()[did]; got != dev.VLESSUUID || got == oldUUID {
		t.Fatalf("xray user after reset: %q", got)
	}
	// Connections of the old credential would count under the same user
	// and go unnoticed later: they are closed now, idle or not.
	if h.xr.restarts != restarts+1 {
		t.Fatalf("restarts = %d, want %d", h.xr.restarts, restarts+1)
	}
	// Until the new installation enrolls, the old key learns why and
	// gets no records (they carry the new credential).
	if code, body := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, oldKey)); code != 403 || errCode(t, body) != clientapi.CodeDeviceReset {
		t.Fatalf("profile with the old key before re-enrollment: %d %s", code, body)
	}
	wantReset := clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}
	status := func(key ed25519.PrivateKey) (int, clientapi.Status) {
		t.Helper()
		code, body := h.call(enroll, clientapi.PathStatus, h.signedReq(clientapi.MethodStatus, did, key))
		var st clientapi.StatusResponse
		json.Unmarshal(body, &st)
		return code, st.Status
	}
	if code, st := status(oldKey); code != 200 || st != wantReset {
		t.Fatalf("status with the old key before re-enrollment: %d %+v", code, st)
	}
	// The admin no longer sees the device as enrolled.
	if st := h.a.Status().Devices[did]; st.EnrolledAt != nil {
		t.Fatalf("superseded enrollment reported: %+v", st)
	}
	// The old link is dead; the old installation cannot take the new one
	// without the new token.
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok, oldKey)); code != 403 || errCode(t, body) != clientapi.CodeInviteInvalid {
		t.Fatalf("old link after reset: %d %s", code, body)
	}

	// The new installation enrolls with the new link.
	newKey1 := newKey()
	code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok2, newKey1))
	if code != 200 {
		t.Fatalf("re-enrollment: %d %s", code, body)
	}
	var p clientapi.Profile
	json.Unmarshal(body, &p)
	if p.Status.State != clientapi.StateActive || p.Usage.DeviceUp+p.Usage.DeviceDown != 1100 {
		t.Fatalf("profile after re-enrollment (usage kept): %+v", p)
	}
	// The same app retrying (lost answer): same answer; another key: used.
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok2, newKey1)); code != 200 {
		t.Fatalf("retry of the re-enrollment: %d", code)
	}
	if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq(did, tok2, newKey())); code != 403 || errCode(t, body) != clientapi.CodeInviteUsed {
		t.Fatalf("third installation with the new link: %d %s", code, body)
	}
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, newKey1)); code != 200 {
		t.Fatalf("profile of the new installation: %d", code)
	}
	if st := h.a.Status().Devices[did]; st.EnrolledAt == nil {
		t.Fatal("re-enrollment not reported")
	}
	// The old key is remembered as replaced, also after a restart.
	h.stop()
	h.start()
	h.tick()
	enroll, client = h.a.EnrollHandler(), h.a.ClientHandler()
	if code, st := status(oldKey); code != 200 || st != wantReset {
		t.Fatalf("status with the replaced key: %d %+v", code, st)
	}
	if code, body := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, oldKey)); code != 403 || errCode(t, body) != clientapi.CodeDeviceReset {
		t.Fatalf("profile with the replaced key: %d %s", code, body)
	}
	if code, st := status(newKey1); code != 200 || st.State != clientapi.StateActive {
		t.Fatalf("status of the new installation: %d %+v", code, st)
	}
	// A foreign key is still just unauthorized.
	if code, st := status(newKey()); code != 401 || st.State != "" {
		t.Fatalf("foreign key: %d %+v", code, st)
	}
	// Revoked later: the old installation hears "revoked", like the new.
	h.apply(h.sign(model.KindDevice, did, model.DeviceTombstone{ClientID: "c-1"}, true))
	if _, st := status(oldKey); st.Reason != clientapi.ReasonDeviceRevoked {
		t.Fatalf("replaced key after revocation: %+v", st)
	}

	// Resets: one to a new installation, one back to the first (its key
	// leaves the replaced list), then more than the node remembers.
	d3 := device("c-1", h.clock.Now())
	tok3, hash3 := model.NewInviteToken()
	d3.Invite = &model.Invite{TokenHash: hash3, ExpiresAt: h.clock.Now().Add(time.Hour)}
	h.apply(h.sign(model.KindDevice, "d-3", d3, false))
	k0, ka, kb, kc, kd := newKey(), newKey(), newKey(), newKey(), newKey()
	if code, _ := h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-3", tok3, k0)); code != 200 {
		t.Fatal("enroll d-3")
	}
	for i, k := range []ed25519.PrivateKey{ka, k0, kb, kc, kd} {
		h.clock.Advance(time.Second)
		tk, hs := model.NewInviteToken()
		d3.Invite = &model.Invite{TokenHash: hs, ExpiresAt: h.clock.Now().Add(time.Hour)}
		d3.VLESSUUID = model.NewUUID()
		h.apply(h.sign(model.KindDevice, "d-3", d3, false))
		if code, body := h.call(enroll, clientapi.PathEnroll, h.enrollReq("d-3", tk, k)); code != 200 {
			t.Fatalf("reset %d: %d %s", i, code, body)
		}
	}
	// Superseded keys are computed from the retained observations: those
	// of the current invite and the four with the latest expiry, so the
	// newest three earlier installations hear "reset"; ka's invite fell
	// out and its key is unknown again.
	for _, k := range []ed25519.PrivateKey{kc, kb, k0} {
		code, body := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, "d-3", k))
		if code != 403 || errCode(t, body) != clientapi.CodeDeviceReset {
			t.Fatalf("superseded key: %d %s", code, body)
		}
	}
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, "d-3", ka)); code != 401 {
		t.Fatalf("key of an invite no longer retained: %d", code)
	}
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, "d-3", kd)); code != 200 {
		t.Fatalf("key in force: %d", code)
	}
	if n := len(h.a.Obs("d-3")); n != 4 {
		t.Fatalf("retained observations of d-3: %d", n)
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
