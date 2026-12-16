package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/vless"
	"kvn/internal/xray"
)

// fakeClock is a settable clock shared by the agent and the fake xray.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeXray simulates a running xray: users, cumulative counters, uptime,
// and restarts that reload users from the config file and zero counters.
type fakeXray struct {
	mu         sync.Mutex
	clock      *fakeClock
	configPath string
	started    time.Time
	up         bool
	users      map[string]string
	counters   map[string]xray.Traffic
	conns      map[string]bool // users with an open connection
	restarts   int
	failAdd    bool
	apiCalls   int
}

func newFakeXray(clock *fakeClock, configPath string) *fakeXray {
	return &fakeXray{clock: clock, configPath: configPath, users: map[string]string{},
		counters: map[string]xray.Traffic{}, conns: map[string]bool{}}
}

var errDown = errors.New("xray down")

func (f *fakeXray) Restart(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarts++
	f.started = f.clock.Now()
	f.up = true
	f.counters = map[string]xray.Traffic{}
	f.users = map[string]string{}
	f.conns = map[string]bool{}
	b, err := os.ReadFile(f.configPath)
	if err != nil {
		return err
	}
	var cfg struct {
		Inbounds []struct {
			Settings struct {
				Clients []struct {
					ID, Email string
				}
			}
		}
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	for _, in := range cfg.Inbounds {
		for _, c := range in.Settings.Clients {
			f.users[c.Email] = c.ID
		}
	}
	return nil
}

// Crash simulates xray dying and systemd restarting it from the config file.
func (f *fakeXray) Crash() { f.Restart(context.Background()) }

func (f *fakeXray) traffic(email string, up, down uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[email]; !ok {
		return // not allowed in: no traffic
	}
	t := f.counters[email]
	t.Up += up
	t.Down += down
	f.counters[email] = t
}

// open opens a long-lived connection for a loaded user. Like real xray,
// removing the user through the API does not close it; a restart does.
func (f *fakeXray) open(email string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[email]; !ok {
		return false
	}
	f.conns[email] = true
	return true
}

// connTraffic passes traffic over an open connection; it reports whether
// the connection is still open.
func (f *fakeXray) connTraffic(email string, up, down uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.conns[email] {
		return false
	}
	t := f.counters[email]
	t.Up += up
	t.Down += down
	f.counters[email] = t
	return true
}

func (f *fakeXray) hasUser(email string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.users[email]
	return ok
}

func (f *fakeXray) Users(ctx context.Context) ([]xray.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.apiCalls++
	if !f.up {
		return nil, errDown
	}
	var out []xray.User
	for e, id := range f.users {
		out = append(out, xray.User{Email: e, UUID: id})
	}
	return out, nil
}

func (f *fakeXray) AddUsers(ctx context.Context, port int, users []xray.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.apiCalls++
	if !f.up {
		return errDown
	}
	if f.failAdd {
		return errors.New("add failed")
	}
	for _, u := range users {
		f.users[u.Email] = u.UUID
	}
	return nil
}

func (f *fakeXray) RemoveUsers(ctx context.Context, emails []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.apiCalls++
	if !f.up {
		return errDown
	}
	for _, e := range emails {
		delete(f.users, e) // counters survive removal, as in real xray
	}
	return nil
}

func (f *fakeXray) UserStats(ctx context.Context) (map[string]xray.Traffic, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return nil, errDown
	}
	out := map[string]xray.Traffic{}
	for k, v := range f.counters {
		out[k] = v
	}
	return out, nil
}

func (f *fakeXray) Uptime(ctx context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return 0, errDown
	}
	return int64(f.clock.Now().Sub(f.started) / time.Second), nil
}

type harness struct {
	t      *testing.T
	dir    string
	clock  *fakeClock
	xr     *fakeXray
	st     *store.Store
	a      *Agent
	priv   ed25519.PrivateKey
	rep    *state.Replica // admin-side replica used for signing
	nodeID string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	h := &harness{t: t, dir: dir, clock: clock, priv: priv, rep: state.NewReplica(pub)}
	h.xr = newFakeXray(clock, filepath.Join(dir, "xray.json"))
	st, err := store.Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(st, pub); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.start()
	h.nodeID = h.a.Identity().NodeID()
	return h
}

// start (re)opens the store and creates a fresh Agent, as after a restart.
func (h *harness) start() {
	h.t.Helper()
	st, err := store.Open(filepath.Join(h.dir, "kvn.db"))
	if err != nil {
		h.t.Fatal(err)
	}
	a, err := New(Options{
		Store:              st,
		XrayAPI:            h.xr,
		RestartXray:        h.xr.Restart,
		XrayConfigPath:     h.xr.configPath,
		XrayConfigGID:      -1,
		XrayAPIAddr:        "127.0.0.1:10085",
		Now:                h.clock.Now,
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartMinInterval: time.Nanosecond,
		APIReadyTimeout:    time.Second,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.st, h.a = st, a
	h.t.Cleanup(func() { st.Close() })
}

func (h *harness) stop() { h.st.Close() }

func (h *harness) sign(kind, id string, payload any, deleted bool) state.Record {
	h.t.Helper()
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
	resp := h.a.Apply(recs)
	if len(resp.Rejected) > 0 {
		h.t.Fatalf("rejected: %+v", resp.Rejected)
	}
}

func (h *harness) nodeRecord() state.Record {
	pub, err := h.a.Identity().Public()
	if err != nil {
		h.t.Fatal(err)
	}
	return h.sign(model.KindNode, h.nodeID, model.Node{
		Name: "n1", Address: "203.0.113.1", NodeKey: pub.NodeKey, Status: model.NodeActive,
		VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: pub.RealityPublicKey, ShortIDs: []string{"0123456789abcdef"}},
	}, false)
}

func (h *harness) tick() {
	h.t.Helper()
	h.a.Tick(context.Background())
}

func (h *harness) total(device string) uint64 {
	u := h.a.Usage().Total(device, model.Period(h.clock.Now()))
	return u.Up + u.Down
}

func device(client string, created time.Time) model.Device {
	return model.Device{ClientID: client, Name: "dev", Type: model.DeviceThird, CreatedAt: created, VLESSUUID: model.NewUUID()}
}

func TestApplyRejectsUnsignedAndForeign(t *testing.T) {
	h := newHarness(t)
	rec := h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false)

	unsigned := rec
	unsigned.Sig = nil
	tampered := rec
	tampered.Payload = []byte(`{"name":"mallory","status":"active"}`)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	foreign := state.Record{Kind: model.KindClient, ID: "c-2", Version: state.HLC{Wall: 1}, Payload: rec.Payload}
	foreign.Sign(otherPriv)

	resp := h.a.Apply([]state.Record{unsigned, tampered, foreign})
	if resp.Applied != 0 || len(resp.Rejected) != 3 {
		t.Fatalf("applied=%d rejected=%+v", resp.Applied, resp.Rejected)
	}
	if len(h.a.Replica().List(model.KindClient)) != 0 {
		t.Fatal("unsigned record reached the replica")
	}
	// Validly signed but malformed payloads are rejected too.
	bad := h.sign(model.KindDevice, "d-1", map[string]string{"client_id": "c-1", "vless_uuid": "nope"}, false)
	if resp := h.a.Apply([]state.Record{bad}); len(resp.Rejected) != 1 {
		t.Fatalf("malformed device accepted: %+v", resp)
	}
	h.apply(rec)
}

func TestReconcileAddsAndRemovesUsersLive(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false))
	h.tick() // first reconcile: restart with the full config
	if h.xr.restarts != 1 || !h.xr.hasUser("d-1") {
		t.Fatalf("restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}

	// A new device is added through the API, without a restart.
	h.apply(h.sign(model.KindDevice, "d-2", device("c-1", now.Add(time.Second)), false))
	h.tick()
	if h.xr.restarts != 1 || !h.xr.hasUser("d-2") {
		t.Fatalf("live add: restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}

	// Pausing the client removes both devices, again without a restart.
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientPaused}, false))
	h.tick()
	if h.xr.restarts != 1 || h.xr.hasUser("d-1") || h.xr.hasUser("d-2") {
		t.Fatalf("pause: restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}
	if st := h.a.Status().Devices["d-1"]; st.Allowed || st.Loaded {
		t.Fatalf("status after pause: %+v", st)
	}

	// The config file always reflects the desired users, so an xray crash
	// does not resurrect paused users.
	h.xr.Crash()
	if h.xr.hasUser("d-1") {
		t.Fatal("config file still lists a paused device")
	}

	// If the live API fails, the agent falls back to a restart.
	h.xr.failAdd = true
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false))
	h.clock.Advance(time.Second)
	h.tick()
	if h.xr.restarts != 3 || !h.xr.hasUser("d-1") || !h.xr.hasUser("d-2") {
		t.Fatalf("fallback: restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}
}

func TestStaticChangeRestarts(t *testing.T) {
	h := newHarness(t)
	h.apply(h.nodeRecord())
	h.tick()
	pub, _ := h.a.Identity().Public()
	h.apply(h.sign(model.KindNode, h.nodeID, model.Node{
		Name: "n1", Address: "203.0.113.1", NodeKey: pub.NodeKey, Status: model.NodeActive,
		VLESS: &model.VLESS{Port: 8443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: pub.RealityPublicKey, ShortIDs: []string{"aa"}},
	}, false))
	h.tick()
	if h.xr.restarts != 2 {
		t.Fatalf("restarts=%d, want 2", h.xr.restarts)
	}
	b, _ := os.ReadFile(h.xr.configPath)
	if !json.Valid(b) || !strings.Contains(string(b), `"port": 8443`) {
		t.Fatalf("config not updated:\n%s", b)
	}
	// Deleting the node's own record removes the inbound.
	h.apply(h.sign(model.KindNode, h.nodeID, nil, true))
	h.tick()
	b, _ = os.ReadFile(h.xr.configPath)
	if strings.Contains(string(b), xray.InboundTag) {
		t.Fatal("inbound kept after node record deletion")
	}
}

func TestDeviceLimitOnApply(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(
		h.sign(model.KindPolicy, "p-1", model.Policy{MaxDevices: 2}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", PolicyID: "p-1", Status: model.ClientActive}, false),
	)
	d1 := h.sign(model.KindDevice, "d-1", device("c-1", now), false)
	d2 := h.sign(model.KindDevice, "d-2", device("c-1", now.Add(time.Second)), false)
	d3 := h.sign(model.KindDevice, "d-3", device("c-1", now.Add(2*time.Second)), false)
	resp := h.a.Apply([]state.Record{d1, d2, d3})
	if resp.Applied != 2 || len(resp.Rejected) != 1 || resp.Rejected[0].ID != "d-3" {
		t.Fatalf("applied=%d rejected=%+v", resp.Applied, resp.Rejected)
	}
	// Updating an existing device is not "adding" one.
	d1b := h.sign(model.KindDevice, "d-1", device("c-1", now), false)
	h.apply(d1b)
	// After a revoke there is room again.
	h.apply(h.sign(model.KindDevice, "d-2", nil, true))
	h.apply(h.sign(model.KindDevice, "d-3", device("c-1", now.Add(3*time.Second)), false))
	// A device of an unknown client is rejected.
	if resp := h.a.Apply([]state.Record{h.sign(model.KindDevice, "d-9", device("c-404", now), false)}); len(resp.Rejected) != 1 {
		t.Fatalf("device of unknown client accepted: %+v", resp)
	}
}

func TestQuotaAndExpiryEnforced(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	exp := now.Add(48 * time.Hour)
	h.apply(h.nodeRecord(),
		h.sign(model.KindPolicy, "p-1", model.Policy{QuotaBytes: 1000, Period: model.PeriodMonth, ExpiresAt: &exp}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", PolicyID: "p-1", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false),
		h.sign(model.KindDevice, "d-2", device("c-1", now.Add(time.Second)), false),
	)
	h.tick()
	h.xr.traffic("d-1", 100, 300)
	h.clock.Advance(10 * time.Second)
	h.tick()
	if !h.xr.hasUser("d-1") || h.total("d-1") != 400 {
		t.Fatalf("under quota: loaded=%v total=%d", h.xr.hasUser("d-1"), h.total("d-1"))
	}
	// The quota is per client: d-2's traffic pushes the client over.
	h.xr.traffic("d-2", 100, 500)
	h.clock.Advance(10 * time.Second)
	h.tick()
	if h.xr.hasUser("d-1") || h.xr.hasUser("d-2") {
		t.Fatal("devices still loaded over quota")
	}
	if r := h.a.Status().Devices["d-1"].Reason; r != "quota exceeded" {
		t.Fatalf("reason = %q", r)
	}
	// Raising the quota lets them back in.
	h.apply(h.sign(model.KindPolicy, "p-1", model.Policy{QuotaBytes: 10000, Period: model.PeriodMonth, ExpiresAt: &exp}, false))
	h.tick()
	if !h.xr.hasUser("d-1") {
		t.Fatal("device not restored after quota raise")
	}
	// Expiry.
	h.clock.Advance(48 * time.Hour)
	h.tick()
	if h.xr.hasUser("d-1") {
		t.Fatal("expired device still loaded")
	}
	if r := h.a.Status().Devices["d-1"].Reason; r != "expired" {
		t.Fatalf("reason = %q", r)
	}
}

func TestUsageSurvivesXrayAndAgentRestarts(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false))
	h.tick()

	step := func(up, down uint64) {
		h.xr.traffic("d-1", up, down)
		h.clock.Advance(10 * time.Second)
		h.tick()
	}
	step(10, 100)
	step(10, 100)
	if got := h.total("d-1"); got != 220 {
		t.Fatalf("total = %d, want 220", got)
	}

	// xray crashes after more traffic that was not polled yet: that
	// traffic is lost, but nothing is double counted afterwards.
	h.xr.traffic("d-1", 1, 1)
	h.clock.Advance(30 * time.Second)
	h.xr.Crash()
	h.clock.Advance(5 * time.Second)
	step(5, 50)
	if got := h.total("d-1"); got != 275 {
		t.Fatalf("after crash total = %d, want 275", got)
	}
	// Counter values now (55) are below the old baseline (220): must not
	// be mistaken for growth later either.
	step(5, 50)
	if got := h.total("d-1"); got != 330 {
		t.Fatalf("total = %d, want 330", got)
	}

	// Agent restart: xray keeps running and keeps its counters. The new
	// agent must continue from the persisted baselines, not recount.
	h.xr.traffic("d-1", 1, 9) // not yet polled when the agent stops
	h.stop()
	h.clock.Advance(20 * time.Second)
	h.start()
	if got := h.total("d-1"); got != 330 {
		t.Fatalf("after reload total = %d, want 330", got)
	}
	h.tick() // flush poll before the startup restart counts the +10
	if got := h.total("d-1"); got != 340 {
		t.Fatalf("after agent restart total = %d, want 340", got)
	}
	step(0, 60)
	if got := h.total("d-1"); got != 400 {
		t.Fatalf("total = %d, want 400", got)
	}
	// The agent's own startup restart of xray must not lose or double count.
	if h.xr.restarts < 3 {
		t.Fatalf("restarts = %d", h.xr.restarts)
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	recs := []state.Record{h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "a", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false),
		h.sign(model.KindDevice, "d-0", nil, true),
	}
	h.apply(recs...)
	h.tick()
	h.xr.traffic("d-1", 7, 70)
	h.clock.Advance(10 * time.Second)
	h.tick()
	digest := h.a.Replica().Digest()
	id1 := h.a.Identity()
	h.stop()

	h.start()
	if got := h.a.Replica().Digest(); len(got) != len(digest) {
		t.Fatalf("digest after reload: %v, want %v", got, digest)
	}
	for k, s := range digest {
		if h.a.Replica().Digest()[k] != s {
			t.Fatalf("record %s differs after reload", k)
		}
	}
	if rec, ok := h.a.Replica().Get(model.KindDevice, "d-0"); !ok || !rec.Deleted {
		t.Fatal("tombstone lost")
	}
	if got := h.total("d-1"); got != 77 {
		t.Fatalf("usage after reload = %d", got)
	}
	id2 := h.a.Identity()
	if id1.NodeID() != id2.NodeID() || id1.RealityKey != id2.RealityKey {
		t.Fatal("identity changed across restart")
	}
}

func TestInitIdempotentAndForeignCluster(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, err := Init(st, pub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Init(st, pub)
	if err != nil {
		t.Fatal(err)
	}
	if a.NodeID() != b.NodeID() || a.RealityKey != b.RealityKey {
		t.Fatal("re-init changed keys")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Init(st, other); !errors.Is(err, ErrOtherCluster) {
		t.Fatalf("foreign root: %v", err)
	}
	if c, _ := LoadIdentity(st); c.NodeID() != a.NodeID() {
		t.Fatal("foreign init modified the identity")
	}
	p, _ := a.Public()
	if pk, _ := vless.RealityPublicKey(a.RealityKey); pk != p.RealityPublicKey {
		t.Fatal("reality public key mismatch")
	}
}

// Losing access must close connections that are already open: xray keeps
// them after the user is removed, so the agent restarts it, but only if
// the removed device was active. Usage stays exact across the restarts.
func TestRevocationCutsOpenConnections(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false),
		h.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-2", device("c-2", now), false),
		h.sign(model.KindClient, "c-3", model.Client{Name: "carol", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-3", device("c-3", now), false))
	h.tick()
	if h.xr.restarts != 1 {
		t.Fatalf("restarts = %d", h.xr.restarts)
	}
	if !h.xr.open("d-1") || !h.xr.open("d-2") {
		t.Fatal("open failed")
	}
	// Both download; one poll sees it.
	h.xr.connTraffic("d-1", 10, 1000)
	h.xr.connTraffic("d-2", 20, 2000)
	h.clock.Advance(10 * time.Second)
	h.tick()

	// Carol never connected: pausing her is a live removal, no restart.
	h.apply(h.sign(model.KindClient, "c-3", model.Client{Name: "carol", Status: model.ClientPaused}, false))
	h.a.reconcileNow(context.Background())
	if h.xr.restarts != 1 || h.xr.hasUser("d-3") {
		t.Fatalf("idle removal: restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}

	// Alice is mid-download (traffic since the last poll) when paused:
	// she is removed and xray restarted at once, closing her connection.
	h.xr.connTraffic("d-1", 1, 500)
	h.clock.Advance(3 * time.Second)
	h.apply(h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientPaused}, false))
	h.a.reconcileNow(context.Background())
	if h.xr.restarts != 2 {
		t.Fatalf("active removal: restarts = %d, want 2", h.xr.restarts)
	}
	if h.xr.connTraffic("d-1", 1, 1) {
		t.Fatal("paused device's connection survived")
	}
	if h.xr.hasUser("d-1") || !h.xr.hasUser("d-2") {
		t.Fatalf("users after cut: %v", h.xr.users)
	}
	// Nothing lost or counted twice: the flush poll before the restart
	// picked up the last 501 bytes.
	if got := h.total("d-1"); got != 1010+501 {
		t.Fatalf("d-1 total = %d, want 1511", got)
	}
	if got := h.total("d-2"); got != 2020 {
		t.Fatalf("d-2 total = %d, want 2020", got)
	}
	// Bob reconnects to the new instance; counting continues from zero
	// counters without a jump.
	if !h.xr.open("d-2") {
		t.Fatal("bob cannot reconnect")
	}
	h.xr.connTraffic("d-2", 5, 50)
	h.clock.Advance(10 * time.Second)
	h.tick()
	if got := h.total("d-2"); got != 2075 {
		t.Fatalf("d-2 total = %d, want 2075", got)
	}
	if h.xr.restarts != 2 {
		t.Fatalf("restarts = %d, want 2", h.xr.restarts)
	}

	// An idle connection is not noticed at removal, but its first traffic
	// afterwards is: the next poll restarts xray.
	h.xr.connTraffic("d-2", 0, 0) // idle
	h.clock.Advance(time.Minute)
	h.tick()
	h.apply(h.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientPaused}, false))
	h.a.reconcileNow(context.Background())
	if h.xr.restarts != 2 || h.xr.hasUser("d-2") {
		t.Fatalf("idle removal: restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}
	if !h.xr.connTraffic("d-2", 7, 70) {
		t.Fatal("connection should still be open in xray")
	}
	h.clock.Advance(10 * time.Second)
	h.tick()
	if h.xr.restarts != 3 {
		t.Fatalf("traffic after removal: restarts = %d, want 3", h.xr.restarts)
	}
	if h.xr.connTraffic("d-2", 1, 1) {
		t.Fatal("connection survived the restart")
	}
	// That traffic is still billed, once.
	if got := h.total("d-2"); got != 2075+77 {
		t.Fatalf("d-2 total = %d, want 2152", got)
	}
	h.clock.Advance(10 * time.Second)
	h.tick()
	if h.xr.restarts != 3 || h.total("d-2") != 2152 {
		t.Fatalf("restarts=%d total=%d", h.xr.restarts, h.total("d-2"))
	}
}

// A cut that the restart rate limit defers is not forgotten.
func TestCutSurvivesDeferredRestart(t *testing.T) {
	h := newHarness(t)
	h.a.opt.RestartMinInterval = time.Hour
	now := h.clock.Now()
	h.apply(h.nodeRecord(),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false))
	h.tick()
	h.xr.open("d-1")
	h.xr.connTraffic("d-1", 1, 100)
	h.apply(h.sign(model.KindDevice, "d-1", nil, true))
	h.a.reconcileNow(context.Background())
	if h.xr.restarts != 1 || h.xr.hasUser("d-1") {
		t.Fatalf("restarts=%d users=%v", h.xr.restarts, h.xr.users)
	}
	h.a.opt.RestartMinInterval = time.Nanosecond
	h.tick()
	if h.xr.restarts != 2 || h.xr.connTraffic("d-1", 1, 1) {
		t.Fatalf("deferred cut not done: restarts=%d", h.xr.restarts)
	}
	if got := h.total("d-1"); got != 101 {
		t.Fatalf("total = %d", got)
	}
}

// rerootRecords re-signs the records of rep for a new root key, as the
// admin CLI does (cmd/kvn resignForReroot).
func rerootRecords(t *testing.T, rep *state.Replica, priv ed25519.PrivateKey) []state.Record {
	t.Helper()
	carry, _ := model.Reroot(rep.Records(), rep.ClusterID(), string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))))
	clock := state.NewClock()
	for i := range carry {
		carry[i].Version = clock.Now()
		carry[i].Sign(priv)
	}
	return carry
}

// Root recovery: the node moves to a new root key. Its own keys, the
// devices and their usage stay; the old root key loses all power; a copy
// of the old database is kept. A bad request changes nothing.
func TestReroot(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now()
	oldCID := h.a.Replica().ClusterID()
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	grant, _ := h.rep.SignGrant(h.priv, aPub)
	h.rep.Apply(grant)
	byA := state.Record{Kind: model.KindClient, ID: "c-2", Version: h.rep.Clock.Now(), Payload: []byte(`{"name":"bob","status":"active"}`)}
	byA.Sign(aPriv)
	h.apply(h.nodeRecord(), grant, byA,
		h.sign(model.KindCluster, oldCID, model.Cluster{Name: "fam"}, false),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		h.sign(model.KindDevice, "d-1", device("c-1", now), false),
		h.sign(model.KindDevice, "d-0", nil, true))
	h.tick()
	h.xr.traffic("d-1", 5, 50)
	h.clock.Advance(10 * time.Second)
	h.tick()
	uuid := h.xr.users["d-1"]
	if uuid == "" || h.total("d-1") != 55 {
		t.Fatal("device not loaded")
	}
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	newCID := string(state.KeyIDOf(newPub))
	recs := rerootRecords(t, h.a.Replica(), newPriv)
	h.stop()

	st, err := store.Open(filepath.Join(h.dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	bad := func(what string, req RerootRequest) {
		t.Helper()
		if _, err := Reroot(st, filepath.Join(h.dir, "bak-"+what), req); err == nil {
			t.Fatalf("%s: accepted", what)
		}
		if _, err := os.Stat(filepath.Join(h.dir, "bak-"+what)); err == nil {
			t.Fatalf("%s: backup written", what)
		}
	}
	var noNode []state.Record
	for _, r := range recs {
		if r.Kind != model.KindNode {
			noNode = append(noNode, r)
		}
	}
	bad("no-node", RerootRequest{RootKey: newPub, Records: noNode})
	bad("old-signature", RerootRequest{RootKey: newPub, Records: append(append([]state.Record{}, recs...), grant)})
	bad("bad-key", RerootRequest{RootKey: newPub[:5], Records: recs})
	backup := filepath.Join(h.dir, "kvn.db.bak")
	res, err := Reroot(st, backup, RerootRequest{RootKey: newPub, Records: recs})
	if err != nil {
		t.Fatal(err)
	}
	if res.OldClusterID != oldCID || res.ClusterID != newCID || res.NodeID != h.nodeID || res.Records != len(recs) {
		t.Fatalf("result = %+v", res)
	}
	st.Close()

	h.start()
	rep := h.a.Replica()
	if rep.ClusterID() != newCID || h.a.Identity().NodeID() != h.nodeID {
		t.Fatalf("cluster %s node %s", rep.ClusterID(), h.a.Identity().NodeID())
	}
	if _, ok := rep.Get(model.KindCluster, newCID); !ok {
		t.Fatal("cluster record not moved to the new cluster id")
	}
	if c, ok := rep.Get(model.KindClient, "c-2"); !ok || c.Author != state.KeyID(newCID) {
		t.Fatal("record of an old admin not carried over")
	}
	if _, ok := rep.Get(state.KindAdmin, string(state.KeyIDOf(aPub))); ok {
		t.Fatal("old admin carried over")
	}
	// Device tombstones are carried over (docs/M3.md, 7.6).
	if r, ok := rep.Get(model.KindDevice, "d-0"); !ok || !r.Deleted || r.Author != state.KeyID(newCID) {
		t.Fatal("device tombstone not carried over")
	}
	h.tick()
	if h.xr.users["d-1"] != uuid || h.total("d-1") != 55 {
		t.Fatalf("device after re-root: uuid %q usage %d", h.xr.users["d-1"], h.total("d-1"))
	}
	// The old root key and the old admin have no power any more.
	resp := h.a.Apply([]state.Record{h.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientPaused}, false)})
	if len(resp.Rejected) != 1 || !strings.Contains(resp.Rejected[0].Error, state.ErrUnknownAuthor.Error()) {
		t.Fatalf("record by the old root: %+v", resp)
	}
	h.tick()
	if !h.xr.hasUser("d-1") {
		t.Fatal("old root paused the client")
	}
	// The backup is the old database.
	b, err := store.Open(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if id, err := LoadIdentity(b); err != nil || string(state.KeyIDOf(id.RootKey)) != oldCID {
		t.Fatalf("backup identity: %v", err)
	}
}

// An agent upgraded in place over an M1 database (schema of d3eda2c, an
// admin vouched for by the node) keeps its keys, records and usage; the
// vouched admin and what it signed are dropped from the database.
func TestUpgradeFromM1Database(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kvn.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// The M1 schema, verbatim.
	if _, err := db.Exec(`
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
	kind TEXT NOT NULL,
	id   TEXT NOT NULL,
	data BLOB NOT NULL,
	PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS usage (
	node   TEXT NOT NULL,
	device TEXT NOT NULL,
	period TEXT NOT NULL,
	up     INTEGER NOT NULL,
	down   INTEGER NOT NULL,
	PRIMARY KEY (node, device, period)
);
CREATE TABLE IF NOT EXISTS baselines (
	email TEXT PRIMARY KEY,
	up    INTEGER NOT NULL,
	down  INTEGER NOT NULL
);`); err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	realityPriv, realityPub, _ := vless.GenerateRealityKey()
	nodeID := string(state.KeyIDOf(nodePub))
	for k, v := range map[string][]byte{"root_key": rootPub, "node_key": nodePriv, "reality_key": []byte(realityPriv), "xray_start": []byte("1")} {
		db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)`, k, v)
	}
	clock := state.NewClock()
	mk := func(priv ed25519.PrivateKey, kind, id string, payload []byte) state.Record {
		r := state.Record{Kind: kind, ID: id, Version: clock.Now(), Payload: payload}
		r.Sign(priv)
		data, _ := json.Marshal(r)
		if _, err := db.Exec(`INSERT INTO records (kind, id, data) VALUES (?, ?, ?)`, kind, id, data); err != nil {
			t.Fatal(err)
		}
		return r
	}
	nodeBody, _ := json.Marshal(model.Node{Name: "n1", Address: "203.0.113.1", NodeKey: nodePub, Status: model.NodeActive,
		VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443", PublicKey: realityPub, ShortIDs: []string{"01"}}})
	nodeRec := mk(rootPriv, model.KindNode, nodeID, nodeBody)
	mk(rootPriv, model.KindClient, "c-1", []byte(`{"name":"alice","status":"active"}`))
	dev, _ := json.Marshal(device("c-1", time.Now()))
	mk(rootPriv, model.KindDevice, "d-1", dev)
	// M1 root recovery: an admin record signed by the node key, embedding
	// the node record, and a record of that admin.
	vPub, vPriv, _ := ed25519.GenerateKey(rand.Reader)
	cert, _ := json.Marshal(nodeRec)
	mk(nodePriv, state.KindAdmin, string(state.KeyIDOf(vPub)), append(append([]byte{}, vPub...), cert...))
	mk(vPriv, model.KindClient, "c-v", []byte(`{"name":"v","status":"active"}`))
	db.Exec(`INSERT INTO usage (node, device, period, up, down) VALUES (?, 'd-1', '2026-12', 100, 900)`, nodeID)
	db.Close()

	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := New(Options{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if a.Identity().NodeID() != nodeID || a.Replica().ClusterID() != string(state.KeyIDOf(rootPub)) {
		t.Fatal("identity changed")
	}
	if got := a.Usage().Total("d-1", "2026-12"); got.Up+got.Down != 1000 {
		t.Fatalf("usage = %+v", got)
	}
	stored, err := st.LoadRecords()
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, r := range stored {
		kept = append(kept, r.Kind+"/"+r.ID)
	}
	slices.Sort(kept)
	if want := []string{"client/c-1", "device/d-1", "node/" + nodeID}; !slices.Equal(kept, want) {
		t.Fatalf("stored records %v, want %v", kept, want)
	}
}

// Revoking an admin drops what it signed from the replica, the database
// and xray; a device of the revoked admin loses access and its open
// connection is cut. Records the revoker re-signed stay.
func TestRevokedAdminRecordsDropped(t *testing.T) {
	for _, resign := range []bool{false, true} {
		h := newHarness(t)
		now := h.clock.Now()
		aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
		grant, err := h.rep.SignGrant(h.priv, aPub)
		if err != nil {
			t.Fatal(err)
		}
		h.rep.Apply(grant)
		byA := func(kind, id string, payload any) state.Record {
			body, _ := json.Marshal(payload)
			rec := state.Record{Kind: kind, ID: id, Version: h.rep.Clock.Now(), Payload: body}
			rec.Sign(aPriv)
			if _, err := h.rep.Apply(rec); err != nil {
				t.Fatal(err)
			}
			return rec
		}
		h.apply(h.nodeRecord(), grant,
			byA(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}),
			byA(model.KindDevice, "d-1", device("c-1", now)),
			h.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false),
			h.sign(model.KindDevice, "d-2", device("c-2", now), false))
		h.tick()
		if !h.xr.hasUser("d-1") || !h.xr.hasUser("d-2") || !h.xr.open("d-1") {
			t.Fatal("devices not loaded")
		}
		h.xr.connTraffic("d-1", 10, 1000)
		h.clock.Advance(10 * time.Second)
		h.tick()
		restarts := h.xr.restarts

		var recs []state.Record
		if resign {
			if recs, err = h.rep.PlanRevoke(h.priv, state.KeyIDOf(aPub), false); err != nil {
				t.Fatal(err)
			}
		} else {
			tomb := state.Record{Kind: state.KindAdmin, ID: string(state.KeyIDOf(aPub)), Version: h.rep.Clock.Now(), Deleted: true, Payload: aPub}
			tomb.Sign(h.priv)
			recs = []state.Record{tomb}
		}
		h.xr.connTraffic("d-1", 1, 100)
		h.apply(recs...)
		h.a.reconcileNow(context.Background())

		stored, err := h.st.LoadRecords()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range stored {
			if r.Author == state.KeyIDOf(aPub) {
				t.Fatalf("resign=%v: record %s/%s of the revoked admin still in the database", resign, r.Kind, r.ID)
			}
		}
		_, inDB := h.a.Replica().Get(model.KindDevice, "d-1")
		if inDB != resign || h.xr.hasUser("d-1") != resign {
			t.Fatalf("resign=%v: device in replica=%v in xray=%v", resign, inDB, h.xr.hasUser("d-1"))
		}
		if !h.xr.hasUser("d-2") {
			t.Fatal("unrelated device lost")
		}
		if resign {
			if h.xr.restarts != restarts || !h.xr.connTraffic("d-1", 1, 1) {
				t.Fatal("re-signed device disturbed")
			}
		} else if h.xr.restarts != restarts+1 || h.xr.connTraffic("d-1", 1, 1) {
			t.Fatalf("dropped device's connection not cut: restarts %d -> %d", restarts, h.xr.restarts)
		}
		// The same after an agent restart.
		h.stop()
		h.start()
		h.tick()
		if _, ok := h.a.Replica().Get(model.KindDevice, "d-1"); ok != resign || h.xr.hasUser("d-1") != resign {
			t.Fatalf("resign=%v after restart: device %v", resign, ok)
		}
	}
}
