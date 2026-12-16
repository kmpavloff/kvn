package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/core/profile"
	"kvn/internal/agent"
	"kvn/internal/clientapi"
	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/secret"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/xray"
)

const enrollUUID = "22222222-2222-4222-8222-222222222222"

// fakeXray keeps the users the agent loads; the simulated tunnel admits a
// VLESS credential only while it is loaded, like the node's xray.
type fakeXray struct {
	mu    sync.Mutex
	path  string
	users map[string]string
	start time.Time
}

func (f *fakeXray) restart(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users, f.start = map[string]string{}, time.Now()
	b, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	var cfg struct {
		Inbounds []struct {
			Settings struct{ Clients []struct{ ID, Email string } }
		}
	}
	json.Unmarshal(b, &cfg)
	for _, in := range cfg.Inbounds {
		for _, c := range in.Settings.Clients {
			f.users[c.Email] = c.ID
		}
	}
	return nil
}

func (f *fakeXray) Users(context.Context) ([]xray.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []xray.User
	for e, id := range f.users {
		out = append(out, xray.User{Email: e, UUID: id})
	}
	return out, nil
}

func (f *fakeXray) AddUsers(_ context.Context, _ int, us []xray.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range us {
		f.users[u.Email] = u.UUID
	}
	return nil
}

func (f *fakeXray) RemoveUsers(_ context.Context, emails []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range emails {
		delete(f.users, e)
	}
	return nil
}

func (f *fakeXray) UserStats(context.Context) (map[string]xray.Traffic, error) {
	return map[string]xray.Traffic{}, nil
}

func (f *fakeXray) Uptime(context.Context) (int64, error) {
	return int64(time.Since(f.start) / time.Second), nil
}

// emailOf returns the loaded user with this credential.
func (f *fakeXray) emailOf(uuid string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for e, id := range f.users {
		if id == uuid {
			return e, true
		}
	}
	return "", false
}

type harness struct {
	t      *testing.T
	dir    string
	xr     *fakeXray
	st     *store.Store
	a      *agent.Agent
	priv   ed25519.PrivateKey
	rep    *state.Replica
	nodeID string
	// tamper, if set, rewrites the node's answers (a malicious node).
	tamper func(path string, body []byte) []byte
	// tunnels counts tunnels opened per credential class.
	tunnels map[string]int
	// lastNonce is the nonce of the last request the node got.
	lastNonce []byte
}

func newHarness(t *testing.T) *harness {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &harness{t: t, dir: dir, priv: priv, rep: state.NewReplica(pub), tunnels: map[string]int{},
		xr: &fakeXray{path: filepath.Join(dir, "xray.json"), users: map[string]string{}}}
	st, err := store.Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Init(st, pub); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.startAgent()
	h.nodeID = h.a.Identity().NodeID()
	return h
}

func (h *harness) startAgent() {
	st, err := store.Open(filepath.Join(h.dir, "kvn.db"))
	if err != nil {
		h.t.Fatal(err)
	}
	a, err := agent.New(agent.Options{Store: st, XrayAPI: h.xr, RestartXray: h.xr.restart,
		XrayConfigPath: h.xr.path, XrayConfigGID: -1, XrayAPIAddr: "127.0.0.1:10085",
		ClientAPIAddr: "127.0.0.1:7071", EnrollAPIAddr: "127.0.0.1:7072",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RestartMinInterval: time.Nanosecond, APIReadyTimeout: time.Second})
	if err != nil {
		h.t.Fatal(err)
	}
	h.st, h.a = st, a
	h.t.Cleanup(func() { st.Close() })
}

func (h *harness) sign(kind, id string, payload any, deleted bool) state.Record {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	rec := state.Record{Kind: kind, ID: id, Version: h.rep.Clock.Now(), Deleted: deleted, Payload: body}
	rec.Sign(h.priv)
	if _, err := h.rep.Apply(rec); err != nil {
		h.t.Fatal(err)
	}
	return rec
}

func (h *harness) apply(recs ...state.Record) {
	h.t.Helper()
	if resp := h.a.Apply(recs); len(resp.Rejected) > 0 {
		h.t.Fatalf("rejected: %+v", resp.Rejected)
	}
	h.a.Tick(context.Background())
}

// setup creates the cluster, the node, a client and a device with an
// invite, and returns the invite link.
func (h *harness) setup(clientStatus string) string {
	pub, _ := h.a.Identity().Public()
	tok, hash := model.NewInviteToken()
	exp := time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	dev := model.Device{ClientID: "c-1", Name: "phone", Type: model.DeviceApp, CreatedAt: time.Now().UTC(),
		VLESSUUID: model.NewUUID(), Invite: &model.Invite{TokenHash: hash, ExpiresAt: exp}}
	h.apply(
		h.sign(model.KindNode, h.nodeID, model.Node{Name: "n1", Address: "203.0.113.1", NodeKey: pub.NodeKey, Status: model.NodeActive,
			VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443", PublicKey: pub.RealityPublicKey,
				ShortIDs: []string{"0123456789abcdef"}, Fingerprint: "chrome"}}, false),
		h.sign(model.KindCluster, h.rep.ClusterID(), model.Cluster{Name: "fam", Enrollment: &model.Enrollment{VLESSUUID: enrollUUID}}, false),
		h.sign(model.KindPolicy, "p-1", model.Policy{Name: "alice", QuotaBytes: 50e9, Period: model.PeriodMonth}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: clientStatus}, false),
		h.sign(model.KindDevice, "d-1", dev, false))
	return h.link("d-1", tok, exp)
}

// link makes the invite link of a device with token tok.
func (h *harness) link(deviceID string, tok []byte, exp time.Time) string {
	pub, _ := h.a.Identity().Public()
	link, err := (&invite.Invite{RootKey: h.priv.Public().(ed25519.PublicKey), EnrollUUID: enrollUUID, DeviceID: deviceID,
		Token: tok, ExpiresAt: exp, Nodes: []invite.Node{{Address: "203.0.113.1", Port: 443, PublicKey: pub.RealityPublicKey,
			ShortID: "0123456789abcdef", SNI: "www.example.com"}}}).Encode()
	if err != nil {
		h.t.Fatal(err)
	}
	return link
}

// reset signs what "kvn device invite --reset" does: a new token and a new
// credential for the device, the rest unchanged. It returns the new link
// and the old credential.
func (h *harness) reset(deviceID string) (string, string) {
	rec, _ := h.rep.Get(model.KindDevice, deviceID)
	var dev model.Device
	json.Unmarshal(rec.Payload, &dev)
	old := dev.VLESSUUID
	tok, hash := model.NewInviteToken()
	exp := time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	dev.VLESSUUID, dev.Invite = model.NewUUID(), &model.Invite{TokenHash: hash, ExpiresAt: exp}
	h.apply(h.sign(model.KindDevice, deviceID, dev, false))
	return h.link(deviceID, tok, exp), old
}

// tunnel simulates the node's xray: a credential that is not loaded gets
// no connection; the enrollment user reaches only the enrollment handler,
// a device only the device handler (xray.Render's routing).
func (h *harness) tunnel(profileJSON string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return nil, nil, err
	}
	email, ok := h.xr.emailOf(p.Servers[0].VLESS.UUID)
	var handler http.Handler
	switch {
	case !ok:
		h.tunnels["refused"]++
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection closed by server (unknown VLESS user)")
		}, func() {}, nil
	case email == model.EnrollmentUserID:
		h.tunnels["enroll"]++
		handler = h.a.EnrollHandler()
	default:
		h.tunnels["device"]++
		handler = h.a.ClientHandler()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != clientapi.ServiceHost {
			http.Error(w, "blocked", http.StatusBadGateway)
			return
		}
		reqBody, _ := io.ReadAll(r.Body)
		var req clientapi.Request
		if json.Unmarshal(reqBody, &req) == nil {
			h.lastNonce = req.Nonce
		}
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, r)
		body := rr.Body.Bytes()
		if h.tamper != nil && rr.Code == 200 {
			body = h.tamper(r.URL.Path, body)
		}
		w.WriteHeader(rr.Code)
		w.Write(body)
	}))
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != clientapi.ServiceAddr {
			return nil, errors.New("blocked")
		}
		return net.Dial("tcp", srv.Listener.Addr().String())
	}
	return dial, srv.Close, nil
}

func (h *harness) newClient(dir string) *Client {
	c, err := New(dir)
	if err != nil {
		h.t.Fatal(err)
	}
	c.tunnel = h.tunnel
	return c
}

func decodeState(t *testing.T, s string) State {
	t.Helper()
	var st State
	if err := json.Unmarshal([]byte(s), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestAcceptRefreshPauseFallback(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	dir := t.TempDir()
	c := h.newClient(dir)
	if _, err := c.Refresh(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("refresh before enrollment: %v", err)
	}
	out, err := c.AcceptInvite(link)
	if err != nil {
		t.Fatal(err)
	}
	st := decodeState(t, out)
	if st.DeviceID != "d-1" || st.Status.State != clientapi.StateActive || st.ClusterName != "fam" || st.ClientName != "alice" ||
		st.QuotaBytes != 50e9 || len(st.Nodes) != 1 || st.Nodes[0].ID != h.nodeID {
		t.Fatalf("state: %s", out)
	}
	if strings.Contains(out, "vless") || strings.Contains(out, "uuid") {
		t.Fatalf("state carries credentials: %s", out)
	}
	for _, f := range []string{"state.json", "device.key"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	// The engine profile carries the device credential from the signed
	// record, which the link did not have.
	v, _ := model.NewView(h.rep)
	ep, err := c.EngineProfile()
	if err != nil || !strings.Contains(ep, v.Devices["d-1"].VLESSUUID) || strings.Contains(link, v.Devices["d-1"].VLESSUUID) {
		t.Fatalf("engine profile: %v %s", err, ep)
	}
	if _, err := c.AcceptInvite(link); err == nil {
		t.Fatal("second accept in the same app")
	}
	// Another app with the same link: the invite is used.
	if _, err := h.newClient(t.TempDir()).AcceptInvite(link); err == nil || !strings.Contains(err.Error(), clientapi.CodeInviteUsed) {
		t.Fatalf("second enrollment with the same token: %v", err)
	}

	if out, err = c.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh: %v %s", err, out)
	}
	if h.tunnels["device"] != 1 {
		t.Fatalf("tunnels: %v", h.tunnels)
	}

	// Paused: the device user is gone from xray; the status comes through
	// the enrollment user.
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientPaused}, false))
	out, err = c.Refresh()
	if err != nil {
		t.Fatalf("refresh while paused: %v", err)
	}
	st = decodeState(t, out)
	if st.Status != (clientapi.Status{State: clientapi.StatePaused, Reason: clientapi.ReasonClientPaused}) || st.LastError == "" {
		t.Fatalf("paused state: %s", out)
	}
	// Enrollment tunnels: accept, the second app's attempt, the fallback.
	if h.tunnels["refused"] != 1 || h.tunnels["enroll"] != 3 {
		t.Fatalf("tunnels: %v", h.tunnels)
	}
	if s, _ := c.State(); decodeState(t, s).Status.State != clientapi.StatePaused {
		t.Fatal("status not stored")
	}
	// Resumed.
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientActive}, false))
	if out, err = c.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive || decodeState(t, out).LastError != "" {
		t.Fatalf("refresh after resume: %v %s", err, out)
	}
	// Revoked device: status says so.
	h.apply(h.sign(model.KindDevice, "d-1", nil, true))
	if out, err = c.Refresh(); err != nil || decodeState(t, out).Status.Reason != clientapi.ReasonDeviceRevoked {
		t.Fatalf("refresh after revocation: %v %s", err, out)
	}
}

// The admin resets the device (reinstall, new phone): the old
// installation shows that access moved, through the enrollment user, and
// also if a node still lets its old credential through; the new
// installation takes over with the same device. A revoked installation may
// accept a new invite.
func TestDeviceReset(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	old := h.newClient(t.TempDir())
	if _, err := old.AcceptInvite(link); err != nil {
		t.Fatal(err)
	}
	link2, oldUUID := h.reset("d-1")
	want := clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}
	out, err := old.Refresh()
	if err != nil || decodeState(t, out).Status != want || decodeState(t, out).LastError == "" {
		t.Fatalf("old installation after the reset: %v %s", err, out)
	}
	// A node that still has the old credential loaded: the profile is
	// refused with device_reset, and the app shows the same state.
	h.xr.mu.Lock()
	h.xr.users["d-1-stale"] = oldUUID
	h.xr.mu.Unlock()
	if out, err = old.Refresh(); err != nil || decodeState(t, out).Status != want {
		t.Fatalf("old installation through a stale node: %v %s", err, out)
	}
	h.xr.mu.Lock()
	delete(h.xr.users, "d-1-stale")
	h.xr.mu.Unlock()
	// The old link is dead; the new one enrolls a new installation.
	if _, err := h.newClient(t.TempDir()).AcceptInvite(link); err == nil || !strings.Contains(err.Error(), clientapi.CodeInviteInvalid) {
		t.Fatalf("old link after the reset: %v", err)
	}
	cur := h.newClient(t.TempDir())
	out, err = cur.AcceptInvite(link2)
	if err != nil || decodeState(t, out).Status.State != clientapi.StateActive || decodeState(t, out).DeviceID != "d-1" {
		t.Fatalf("new installation: %v %s", err, out)
	}
	if out, err = cur.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("new installation refresh: %v %s", err, out)
	}
	// The old one still knows why (its key is remembered as replaced).
	if out, err = old.Refresh(); err != nil || decodeState(t, out).Status != want {
		t.Fatalf("old installation after the new one enrolled: %v %s", err, out)
	}
	// Access moves back to the old installation with a new invite: being
	// revoked, it may accept one (same device key).
	if _, err := cur.AcceptInvite(link2); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("active installation accepted another invite: %v", err)
	}
	link3, _ := h.reset("d-1")
	if out, err = old.AcceptInvite(link3); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("revoked installation accepting a new invite: %v %s", err, out)
	}
	if out, err = old.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("old installation back: %v %s", err, out)
	}
	if out, err = cur.Refresh(); err != nil || decodeState(t, out).Status != want {
		t.Fatalf("second installation after moving back: %v %s", err, out)
	}
}

func TestExpiredAndBadLinks(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	c := h.newClient(t.TempDir())
	if _, err := c.AcceptInvite("kvn://i/AAAA"); err == nil {
		t.Fatal("bad link accepted")
	}
	c.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := c.AcceptInvite(link); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired link: %v", err)
	}
}

// A malicious node cannot get unsigned or altered records accepted.
func TestForgedProfileRejected(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	c := h.newClient(t.TempDir())
	if _, err := c.AcceptInvite(link); err != nil {
		t.Fatal(err)
	}
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	rogueNode, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, f := range map[string]func(p *clientapi.Profile){
		"node signed by a non-admin": func(p *clientapi.Profile) {
			id := string(state.KeyIDOf(rogueNode))
			r := state.Record{Kind: model.KindNode, ID: id, Version: state.HLC{Wall: 1 << 50},
				Payload: mustJSON(model.Node{Name: "evil", Address: "198.51.100.1", NodeKey: rogueNode, Status: model.NodeActive})}
			r.Sign(rogue)
			p.Records = append(p.Records, r)
		},
		"device credential changed": func(p *clientapi.Profile) {
			for i, r := range p.Records {
				if r.Kind == model.KindDevice {
					p.Records[i].Payload = bytes.Replace(r.Payload, []byte(`"vless_uuid":"`), []byte(`"vless_uuid":"0`), 1)
				}
			}
		},
		"other cluster without root change": func(p *clientapi.Profile) { p.ClusterID = "0123456789abcdef" },
	} {
		h.tamper = func(path string, body []byte) []byte {
			var p clientapi.Profile
			json.Unmarshal(body, &p)
			f(&p)
			return mustJSON(p)
		}
		if _, err := c.Refresh(); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// Nothing of it was stored.
	h.tamper = nil
	ep, _ := c.EngineProfile()
	if strings.Contains(ep, "198.51.100.1") {
		t.Fatal("rogue node stored")
	}
	// Omitting records removes nothing: the app keeps what it verified.
	devUUID := func() string { v, _ := model.NewView(h.rep); return v.Devices["d-1"].VLESSUUID }()
	h.tamper = func(path string, body []byte) []byte {
		var p clientapi.Profile
		json.Unmarshal(body, &p)
		var keep []state.Record
		for _, r := range p.Records {
			if r.Kind != model.KindDevice && r.Kind != model.KindNode {
				keep = append(keep, r)
			}
		}
		p.Records = keep
		return mustJSON(p)
	}
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if ep, _ := c.EngineProfile(); !strings.Contains(ep, devUUID) || !strings.Contains(ep, "203.0.113.1") {
		t.Fatalf("omitted records lost: %s", ep)
	}
	// A rollback to an older signed version is ignored (merge keeps the newer).
	old, _ := h.rep.Get(model.KindClient, "c-1")
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice2", PolicyID: "p-1", Status: model.ClientActive}, false))
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClientName != "alice2" {
		t.Fatalf("refresh: %v %s", err, out)
	}
	h.tamper = func(path string, body []byte) []byte {
		var p clientapi.Profile
		json.Unmarshal(body, &p)
		for i, r := range p.Records {
			if r.Kind == model.KindClient {
				p.Records[i] = old
			}
		}
		return mustJSON(p)
	}
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClientName != "alice2" {
		t.Fatalf("rollback: %v %s", err, out)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// Root change: accepted from the known node after "kvn admin recover";
// a statement signed by an unknown key is rejected; afterwards profiles
// under the old root are rejected.
func TestRootChange(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	c := h.newClient(t.TempDir())
	if _, err := c.AcceptInvite(link); err != nil {
		t.Fatal(err)
	}
	oldRoot := h.priv.Public().(ed25519.PublicKey)
	// Keep an old-root profile to replay later.
	var oldProfile []byte
	h.tamper = func(path string, body []byte) []byte { oldProfile = append([]byte{}, body...); return body }
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	h.tamper = nil

	// Root recovery on the node.
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	carry, _ := model.Reroot(h.a.Replica().Records(), h.rep.ClusterID(), string(state.KeyIDOf(newPub)))
	clock := state.NewClock()
	for i := range carry {
		carry[i].Version = clock.Now()
		carry[i].Sign(newPriv)
	}
	h.st.Close()
	st, _ := store.Open(filepath.Join(h.dir, "kvn.db"))
	if _, err := agent.Reroot(st, filepath.Join(h.dir, "bak"), agent.RerootRequest{RootKey: newPub, Records: carry}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.startAgent()
	h.a.Tick(context.Background())

	// An announcement signed by a key the app does not know is refused.
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	h.tamper = func(path string, body []byte) []byte {
		var p clientapi.Profile
		json.Unmarshal(body, &p)
		p.RootChange = clientapi.SignRootChange(rogue, p.NodeID, p.RootKey, nil)
		return mustJSON(p)
	}
	if _, err := c.Refresh(); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("root change by an unknown key: %v", err)
	}
	if s, _ := c.State(); decodeState(t, s).ClusterID != string(state.KeyIDOf(oldRoot)) {
		t.Fatal("cluster changed after a refused root change")
	}
	// The real announcement, by the node the app knows.
	h.tamper = nil
	out, err := c.Refresh()
	if err != nil {
		t.Fatalf("root change from the known node: %v", err)
	}
	s := decodeState(t, out)
	if s.ClusterID != string(state.KeyIDOf(newPub)) || s.RootChangedAt == nil || s.Status.State != clientapi.StateActive {
		t.Fatalf("after root change: %s", out)
	}
	// The device credentials did not change; refresh keeps working.
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != string(state.KeyIDOf(newPub)) {
		t.Fatalf("refresh under the new root: %v", err)
	}
	// A profile signed by the old root (replayed) is rejected now.
	h.tamper = func(path string, body []byte) []byte { return oldProfile }
	if _, err := c.Refresh(); err == nil {
		t.Fatal("old-root profile accepted after the root change")
	}
	// So is a root change back to the old root, even signed by the node.
	nodeKey := h.a.Identity().NodeKey
	h.tamper = func(path string, body []byte) []byte {
		var p clientapi.Profile
		json.Unmarshal(oldProfile, &p)
		p.RootChange = clientapi.SignRootChange(nodeKey, p.NodeID, oldRoot, h.lastNonce)
		return mustJSON(p)
	}
	if _, err := c.Refresh(); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("root change back to the old root: %v", err)
	}
}

// With a sealed store the state file is encrypted; a damaged, swapped or
// plain state, or a damaged device key, is ErrCorruptState, never "not
// enrolled".
func TestSealedState(t *testing.T) {
	key := make([]byte, secret.KeySize)
	rand.Read(key)
	sealed, _ := secret.NewSealed(key)
	dir := t.TempDir()
	keys := &sealedKeys{s: sealed, path: filepath.Join(dir, "device.key")}
	c, err := NewWithStores(dir, keys, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.State(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("empty: %v", err)
	}
	s := &stored{RootKey: make([]byte, 32), DeviceID: "d-secret-q1", NodeID: "n1", Pinned: "vless:n1"}
	if err := c.save(s); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFile)
	raw, _ := os.ReadFile(path)
	if !secret.IsSealed(raw) || bytes.Contains(raw, []byte("d-secret-q1")) {
		t.Fatal("state not sealed")
	}
	if got, err := c.load(); err != nil || got.DeviceID != "d-secret-q1" || got.Pinned != "vless:n1" {
		t.Fatalf("load: %+v %v", got, err)
	}
	if p, err := c.Pinned(); err != nil || p != "vless:n1" {
		t.Fatalf("pinned: %q %v", p, err)
	}
	plain, _ := json.Marshal(s)
	flipped := bytes.Clone(raw)
	flipped[len(flipped)-3] ^= 4
	for name, content := range map[string][]byte{"flipped": flipped, "plain": plain, "garbage": []byte("x")} {
		os.WriteFile(path, content, 0o600)
		if _, err := c.State(); !errors.Is(err, ErrCorruptState) || errors.Is(err, ErrNotEnrolled) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := c.EngineProfile(); !errors.Is(err, ErrCorruptState) {
			t.Fatalf("%s profile: %v", name, err)
		}
		if err := c.SetPinned(""); !errors.Is(err, ErrCorruptState) {
			t.Fatalf("%s pin: %v", name, err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, content) {
			t.Fatalf("%s: damaged state rewritten", name)
		}
	}
	// A damaged device key.
	if _, err := c.deviceKey(); err != nil {
		t.Fatal(err)
	}
	k, _ := os.ReadFile(keys.path)
	k[len(k)-1] ^= 1
	os.WriteFile(keys.path, k, 0o600)
	if _, err := c.deviceKey(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("device key: %v", err)
	}
}

type sealedKeys struct {
	s    *secret.Sealed
	path string
}

func (k *sealedKeys) LoadDeviceKey() ([]byte, error) {
	b, err := k.s.Read(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (k *sealedKeys) SaveDeviceKey(seed []byte) error { return k.s.Write(k.path, seed) }
