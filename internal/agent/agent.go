// Package agent is the core of kvn-agent: it holds the node's replica and
// traffic counters, keeps xray in sync with the signed configuration,
// meters per-device traffic and enforces client policies.
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/policy"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/vless"
	"kvn/internal/xray"
)

// Options configures an Agent. Zero values get sensible defaults where noted.
type Options struct {
	Store   *store.Store
	XrayAPI xray.API
	// RestartXray restarts the xray service, which then reads the config
	// file. It must return once the restart has been initiated.
	RestartXray func(ctx context.Context) error
	// XrayVersion reports the installed xray version (optional).
	XrayVersion func(ctx context.Context) string
	// XrayConfigPath is where the rendered config is written.
	XrayConfigPath string
	// XrayConfigGID, if >= 0, is the group that owns the config file (the
	// group xray runs as); the file is then 0640, otherwise 0600.
	XrayConfigGID int
	XrayAPIAddr   string
	// ClientAPIAddr and EnrollAPIAddr are the loopback listeners of the
	// client API for devices and for the enrollment user; the xray config
	// routes the service name to them (empty: not routed).
	ClientAPIAddr string
	EnrollAPIAddr string
	// PeerAPIAddr is the loopback peer listener the xray config routes the
	// peer user to; PeerProxyAddr the loopback HTTP proxy inbound of xray
	// the agent reaches its neighbours through (empty: none).
	PeerAPIAddr   string
	PeerProxyAddr string
	// AdminVLESSAddr is the loopback listener of the admin API inside VLESS
	// (docs/M3.md, 7.7): the xray config routes the peer user with the
	// admin service name to it (empty: not routed, feature not announced).
	AdminVLESSAddr string
	// PeerTransport carries calls to neighbours (requests for
	// http://<node-id>.peer.kvn.invalid/...); nil: no exchange with
	// neighbours. kvn-agent uses an HTTP client through PeerProxyAddr.
	PeerTransport http.RoundTripper
	// PeerInterval and PeerJitter schedule the rounds with each neighbour
	// (default 30s and 5s).
	PeerInterval time.Duration
	PeerJitter   time.Duration
	AgentVersion string
	PollInterval time.Duration    // default 10s
	Now          func() time.Time // default time.Now
	Log          *slog.Logger
	// RestartMinInterval rate-limits xray restarts (default 5s).
	RestartMinInterval time.Duration
	// APIReadyTimeout bounds the wait for xray's API after a restart (default 15s).
	APIReadyTimeout time.Duration
}

type Agent struct {
	opt   Options
	id    *Identity
	rep   *state.Replica
	usage *state.UsageSet
	kick  chan struct{}

	applyMu sync.Mutex // serializes Apply (device limit check + apply)

	cs clientState // client API (client.go)
	ps peerState   // node-to-node exchange (peer.go)

	adminNonces *nonceCache // the admin API inside VLESS (adminvless.go)

	reports *state.ReportSet // latest report of every node (report.go)
	rs      reportState
	// peerFeat is announced to neighbours (tests drop "reports" or
	// "enroll_obs" to play an M3.1 or M3.2 agent).
	peerFeat []string

	mu            sync.Mutex // serializes poll/reconcile and guards the fields below
	meter         *meter
	runningStatic []byte            // static config part xray was last (re)started with
	loaded        map[string]string // email -> uuid currently in xray
	decisions     map[string]policy.Decision
	lastRestart   time.Time
	lastPoll      time.Time
	lastErr       string
	xrayUp        bool
	xrayVersion   string
	// lastActive is when each user last had traffic (this xray instance).
	lastActive map[string]time.Time
	// needCut is set when a user that lost access may still have an open
	// connection; only an xray restart closes it (see reconcile).
	needCut bool

	// runtime is a copy of the fields above as of the last reconcile, for
	// readers that must not wait for one (node reports, made while
	// answering a neighbour).
	runtime atomic.Pointer[runtimeSnap]
}

type runtimeSnap struct {
	xrayUp      bool
	users       int
	lastPoll    time.Time
	lastErr     string
	xrayVersion string
}

// New loads the node's identity and persisted state.
func New(opt Options) (*Agent, error) {
	if opt.PollInterval == 0 {
		opt.PollInterval = 10 * time.Second
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.RestartMinInterval == 0 {
		opt.RestartMinInterval = 5 * time.Second
	}
	if opt.APIReadyTimeout == 0 {
		opt.APIReadyTimeout = 15 * time.Second
	}
	if opt.PeerInterval == 0 {
		opt.PeerInterval = 30 * time.Second
		if opt.PeerJitter == 0 {
			opt.PeerJitter = 5 * time.Second
		}
	}
	id, err := LoadIdentity(opt.Store)
	if err != nil {
		return nil, err
	}
	a := &Agent{
		opt:   opt,
		id:    id,
		rep:   state.NewReplica(id.RootKey),
		usage: state.NewUsageSet(),
		kick:  make(chan struct{}, 1),
		ps:    newPeerState(),

		adminNonces: newNonceCache(adminNoncesPerKey, maxAdminNonces),

		reports:  state.NewReportSet(),
		peerFeat: []string{peerapi.FeatureRecords, peerapi.FeatureReports, peerapi.FeatureEnrollObs},

		lastActive: map[string]time.Time{},
	}
	recs, err := opt.Store.LoadRecords()
	if err != nil {
		return nil, fmt.Errorf("agent: load records: %w", err)
	}
	if _, errs := a.rep.ApplyAll(recs); len(errs) > 0 {
		// A stored record that no longer verifies means the database was
		// tampered with or written by an agent with other trust rules (M1
		// accepted admins vouched for by a node); drop it and keep running
		// on the valid ones.
		for _, e := range errs {
			opt.Log.Warn("stored record rejected", "err", e)
		}
		if err := opt.Store.ReplaceRecords(a.rep.Records(), nil); err != nil {
			return nil, fmt.Errorf("agent: drop rejected records: %w", err)
		}
	}
	usage, err := opt.Store.LoadUsage()
	if err != nil {
		return nil, fmt.Errorf("agent: load usage: %w", err)
	}
	for k, u := range usage {
		a.usage.Merge(k, u)
	}
	baselines, err := opt.Store.LoadBaselines()
	if err != nil {
		return nil, fmt.Errorf("agent: load baselines: %w", err)
	}
	var startWall int64
	if v, err := opt.Store.Meta(metaXrayStart); err == nil {
		startWall, _ = strconv.ParseInt(string(v), 10, 64)
	}
	a.meter = newMeter(baselines, startWall)
	if err := a.loadEnrollments(); err != nil {
		return nil, fmt.Errorf("agent: load enrollments: %w", err)
	}
	if err := a.loadReports(); err != nil {
		return nil, fmt.Errorf("agent: load node reports: %w", err)
	}
	a.purgeCompromised()
	return a, nil
}

func (a *Agent) Identity() *Identity     { return a.id }
func (a *Agent) Replica() *state.Replica { return a.rep }
func (a *Agent) Usage() *state.UsageSet  { return a.usage }

// Run reconciles xray with the state and polls traffic until ctx is done.
func (a *Agent) Run(ctx context.Context) error {
	a.mu.Lock()
	a.reconcile(ctx)
	a.mu.Unlock()
	if a.opt.PeerTransport != nil {
		pctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { a.runPeers(pctx); close(done) }()
		defer func() { stop(); <-done }()
	}
	t := time.NewTicker(a.opt.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.mu.Lock()
			a.poll(context.WithoutCancel(ctx)) // flush counters on shutdown
			a.mu.Unlock()
			return ctx.Err()
		case <-t.C:
			a.Tick(ctx)
		case <-a.kick:
			a.reconcileNow(ctx)
			// Records from the admin go to the neighbours now, after the
			// reconcile (a new neighbour's outbound may need a restart).
			if a.ps.fanout.Swap(false) {
				a.kickPeers()
			}
		}
	}
}

// Tick polls traffic and reconciles once. Run calls it periodically; tests
// call it directly. When by this node's counters a client has just crossed
// its quota, a new report goes to every neighbour at once (docs/M3.md,
// 4.2).
func (a *Agent) Tick(ctx context.Context) {
	a.mu.Lock()
	prev := a.decisions
	if err := a.poll(ctx); err != nil {
		a.opt.Log.Debug("poll failed", "err", err)
	}
	a.reconcile(ctx)
	crossed := quotaCrossed(prev, a.decisions)
	a.mu.Unlock()
	if crossed && a.reportsEnabled() {
		a.opt.Log.Info("a client crossed its quota on this node; sending a report to the neighbours")
		a.rs.force.Store(true)
		a.kickPeers()
	}
}

// reconcileNow reconciles without polling first, as after Apply.
func (a *Agent) reconcileNow(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reconcile(ctx)
}

func (a *Agent) trigger() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// poll reads xray's counters and records the increments. Caller holds a.mu.
func (a *Agent) poll(ctx context.Context) error {
	api := a.opt.XrayAPI
	before, err := api.Uptime(ctx)
	if err != nil {
		a.xrayUp = false
		return err
	}
	t0 := time.Now()
	sample, err := api.UserStats(ctx)
	if err != nil {
		return err
	}
	after, err := api.Uptime(ctx)
	if err != nil {
		return err
	}
	a.xrayUp = true
	if !sameInstance(before, after, time.Since(t0)) {
		return errors.New("xray restarted during poll; sample discarded")
	}
	now := a.opt.Now()
	deltas := a.meter.observe(sample, after, now)
	period := model.Period(now)
	nodeID := a.id.NodeID()
	touched := map[state.UsageKey]bool{}
	for email, d := range deltas {
		// The enrollment and peer users are no devices: nothing to account.
		if !model.ValidID(email) || email == model.EnrollmentUserID || email == model.PeerUserID {
			continue
		}
		a.lastActive[email] = now
		// Traffic of a user that is no longer loaded comes from a
		// connection opened before its removal: xray keeps such
		// connections open, so it has to be restarted.
		if _, ok := a.loaded[email]; !ok && a.runningStatic != nil && !a.needCut {
			a.opt.Log.Info("device without access still has an open connection", "device", email)
			a.needCut = true
		}
		k := state.UsageKey{Node: nodeID, Device: email, Period: period}
		a.usage.Add(k, d.Up, d.Down)
		touched[k] = true
	}
	snap := a.usage.Snapshot()
	changed := make(map[state.UsageKey]state.Usage, len(touched))
	for k := range touched {
		changed[k] = snap[k]
	}
	baselines := make(map[string]store.Baseline, len(a.meter.baselines))
	for k, v := range a.meter.baselines {
		baselines[k] = v
	}
	meta := map[string][]byte{metaXrayStart: []byte(strconv.FormatInt(a.meter.startWall, 10))}
	if err := a.opt.Store.SavePoll(changed, baselines, meta); err != nil {
		a.lastErr = "persist usage: " + err.Error()
		a.opt.Log.Error("persist usage", "err", err)
		return err
	}
	a.lastPoll = now
	return nil
}

// desired computes the xray config and the users that should be loaded.
func (a *Agent) desired() (xray.ServerConfig, map[string]policy.Decision) {
	view, errs := model.NewView(a.rep)
	for _, e := range errs {
		a.opt.Log.Debug("undecodable record", "err", e)
	}
	decisions := policy.Evaluate(view, a.usage, a.opt.Now())
	cfg := xray.ServerConfig{APIAddr: a.opt.XrayAPIAddr, ClientAPIAddr: a.opt.ClientAPIAddr, EnrollAPIAddr: a.opt.EnrollAPIAddr,
		PeerAPIAddr: a.opt.PeerAPIAddr, PeerProxyAddr: a.opt.PeerProxyAddr, AdminVLESSAddr: a.opt.AdminVLESSAddr}
	// The neighbours' outbounds, from their signed node records, with the
	// peer user's credential.
	for _, id := range neighbourIDs(view, a.id.NodeID()) {
		n := view.Nodes[id].VLESS
		cfg.Peers = append(cfg.Peers, xray.Peer{NodeID: id, Address: view.Nodes[id].Address, Port: n.Port, SNI: n.SNI,
			PublicKey: n.PublicKey, ShortID: n.ShortIDs[0], Fingerprint: n.Fingerprint, UUID: view.Peering.VLESSUUID})
	}
	self := view.Nodes[a.id.NodeID()]
	if self == nil || self.VLESS == nil {
		return cfg, decisions
	}
	v := self.VLESS
	if pub, err := vless.RealityPublicKey(a.id.RealityKey); err != nil || pub != v.PublicKey {
		a.opt.Log.Warn("node record's reality public key does not match the local key; clients will fail to connect")
	}
	in := &xray.Inbound{
		Port:       v.Port,
		SNI:        v.SNI,
		Dest:       v.Dest,
		PrivateKey: a.id.RealityKey,
		ShortIDs:   v.ShortIDs,
	}
	for id, d := range decisions {
		if d.Allowed {
			in.Users = append(in.Users, xray.User{Email: id, UUID: view.Devices[id].VLESSUUID})
		}
	}
	// The enrollment user reaches only the enrollment listener (xray
	// routing, see xray.Render).
	if c := view.Cluster; c != nil && c.Enrollment != nil {
		in.Users = append(in.Users, xray.User{Email: model.EnrollmentUserID, UUID: c.Enrollment.VLESSUUID})
	}
	// The peer user reaches only the peer listener (docs/M3.md, 3.2).
	if p := view.Peering; p != nil {
		in.Users = append(in.Users, xray.User{Email: model.PeerUserID, UUID: p.VLESSUUID})
	}
	cfg.Inbound = in
	return cfg, decisions
}

// reconcile brings the config file and the running xray in line with the
// state. Caller holds a.mu.
//
// Removing a user through the xray API only stops new connections: xray
// 26.11.9 has no API call that closes a user's established connections
// (rmu, rmi/adi and routing rules all leave them running), so a removed
// user's long download would go on. The agent therefore restarts xray when
// a user that lost access was active recently or shows traffic after its
// removal. A restart drops every connection on the node; clients reconnect
// within seconds. Nobody active means no restart.
func (a *Agent) reconcile(ctx context.Context) {
	defer func() {
		a.runtime.Store(&runtimeSnap{xrayUp: a.xrayUp, users: len(a.loaded), lastPoll: a.lastPoll,
			lastErr: a.lastErr, xrayVersion: a.xrayVersion})
	}()
	cfg, decisions := a.desired()
	a.decisions = decisions
	if err := a.reconcileXray(ctx, cfg); err != nil {
		a.lastErr = err.Error()
		a.opt.Log.Warn("reconcile xray", "err", err)
		return
	}
	a.lastErr = ""
}

func (a *Agent) reconcileXray(ctx context.Context, cfg xray.ServerConfig) error {
	full, err := xray.Render(cfg)
	if err != nil {
		return err
	}
	static, err := xray.StaticPart(cfg)
	if err != nil {
		return err
	}
	if err := a.writeConfig(full); err != nil {
		return fmt.Errorf("write xray config: %w", err)
	}
	want := map[string]string{}
	if cfg.Inbound != nil {
		for _, u := range cfg.Inbound.Users {
			want[u.Email] = u.UUID
		}
	}
	// The listener, Reality keys or SNI changed (or this is the first
	// reconcile since the agent started and the running config is
	// unknown): only a restart applies that.
	if !bytes.Equal(static, a.runningStatic) {
		if err := a.restart(ctx); err != nil {
			return err
		}
		a.runningStatic = static
		a.loaded = want
		return nil
	}
	if cfg.Inbound == nil {
		a.loaded = want
		return nil
	}
	if err := a.syncUsers(ctx, cfg.Inbound.Port, want); err != nil {
		a.opt.Log.Warn("live user update failed, restarting xray", "err", err)
		if err := a.restart(ctx); err != nil {
			return err
		}
		a.loaded = want
		return nil
	}
	if a.needCut {
		a.opt.Log.Info("restarting xray to close connections of devices that lost access")
		if err := a.restart(ctx); err != nil {
			return err
		}
		a.loaded = want
	}
	return nil
}

// activeWindow is how recently a removed user must have had traffic for
// its removal to restart xray. Two poll intervals cover the gap between
// the last poll and the removal; an idle connection that wakes up later is
// caught by poll (traffic of a user that is not loaded).
func (a *Agent) activeWindow() time.Duration { return 2 * a.opt.PollInterval }

// syncUsers adds and removes users through the xray API without a restart.
func (a *Agent) syncUsers(ctx context.Context, port int, want map[string]string) error {
	api := a.opt.XrayAPI
	cur, err := api.Users(ctx)
	if err != nil {
		return err
	}
	have := map[string]string{}
	for _, u := range cur {
		have[u.Email] = u.UUID
	}
	var remove []string
	var add []xray.User
	credChanged := false
	for email, uuid := range have {
		if w, ok := want[email]; !ok || w != uuid {
			remove = append(remove, email)
			credChanged = credChanged || ok
		}
	}
	for email, uuid := range want {
		if h, ok := have[email]; !ok || h != uuid {
			add = append(add, xray.User{Email: email, UUID: uuid})
		}
	}
	if len(remove) == 0 && len(add) == 0 {
		a.loaded = have
		return nil
	}
	if len(remove) > 0 {
		// Fresh counters: was any of them active just now?
		if err := a.poll(ctx); err != nil {
			a.opt.Log.Debug("poll before user removal failed", "err", err)
		}
		now := a.opt.Now()
		if credChanged {
			// A device got a new credential (reset): connections made with
			// the old one count under the same user, so the poll cannot
			// tell them apart later; close them all now.
			a.needCut = true
		}
		for _, email := range remove {
			if t, ok := a.lastActive[email]; ok && now.Sub(t) <= a.activeWindow() {
				a.needCut = true
			}
		}
	}
	if err := api.RemoveUsers(ctx, remove); err != nil {
		return err
	}
	if err := api.AddUsers(ctx, port, add); err != nil {
		return err
	}
	cur, err = api.Users(ctx)
	if err != nil {
		return err
	}
	if len(cur) != len(want) {
		return fmt.Errorf("xray has %d users after update, want %d", len(cur), len(want))
	}
	for _, u := range cur {
		if want[u.Email] != u.UUID {
			return fmt.Errorf("xray user %s does not match after update", u.Email)
		}
	}
	a.loaded = want
	a.opt.Log.Info("xray users updated", "added", len(add), "removed", len(remove))
	return nil
}

func (a *Agent) restart(ctx context.Context) error {
	if since := time.Since(a.lastRestart); since < a.opt.RestartMinInterval {
		// Retry as soon as the rate limit allows instead of waiting for
		// the next poll tick.
		time.AfterFunc(a.opt.RestartMinInterval-since, a.trigger)
		return fmt.Errorf("xray restart deferred (last restart %s ago)", since.Round(time.Second))
	}
	// Flush counters of the old instance first.
	_ = a.poll(ctx)
	a.lastRestart = time.Now()
	a.opt.Log.Info("restarting xray")
	if err := a.opt.RestartXray(ctx); err != nil {
		return fmt.Errorf("restart xray: %w", err)
	}
	// "systemctl restart" returns after the new process started, so its
	// counters begin at zero and no connection of the old one survives.
	a.meter.restarted()
	a.lastActive = map[string]time.Time{}
	a.needCut = false
	deadline := time.Now().Add(a.opt.APIReadyTimeout)
	for {
		if _, err := a.opt.XrayAPI.Uptime(ctx); err == nil {
			a.xrayUp = true
			break
		} else if time.Now().After(deadline) {
			a.xrayUp = false
			return fmt.Errorf("xray API not ready after restart: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	if a.opt.XrayVersion != nil {
		a.xrayVersion = a.opt.XrayVersion(ctx)
	}
	return nil
}

// writeConfig atomically replaces the xray config file if its content changed.
func (a *Agent) writeConfig(data []byte) error {
	path := a.opt.XrayConfigPath
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".xray-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	mode := os.FileMode(0o600)
	if a.opt.XrayConfigGID >= 0 {
		mode = 0o640
		if err := f.Chown(-1, a.opt.XrayConfigGID); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ErrDeviceLimit rejects a new device beyond the client's device limit.
var ErrDeviceLimit = errors.New("device limit reached or client unknown")

// Apply verifies and applies signed records from the admin, persists them,
// triggers a reconcile and then a round with every neighbour. A record
// that fails signature verification, payload validation or the device
// limit is rejected; the others are applied (records from neighbours:
// ApplyFromPeer).
// Records of an admin the batch revokes are dropped, and the reconcile
// removes them from xray, cutting their connections like any loss of
// access.
func (a *Agent) Apply(recs []state.Record) agentapi.ApplyResponse {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	var resp agentapi.ApplyResponse
	reject := func(r state.Record, err error) {
		resp.Rejected = append(resp.Rejected, agentapi.Rejection{Kind: r.Kind, ID: r.ID, Error: err.Error()})
	}
	var others []state.Record
	type dev struct {
		rec state.Record
		d   *model.Device
	}
	var devices []dev
	for _, r := range recs {
		e, err := model.Decode(r)
		if err != nil {
			reject(r, err)
			continue
		}
		if r.Kind == model.KindRouting && r.ID != a.rep.ClusterID() {
			// One per cluster, by the cluster ID (docs/M5.md, 4.1).
			reject(r, errors.New("routing: the record's id must be the cluster id"))
			continue
		}
		if d, ok := e.(*model.Device); ok {
			devices = append(devices, dev{r, d})
			continue
		}
		others = append(others, r)
	}
	n, errs := a.rep.ApplyAll(others)
	resp.Applied += n
	for _, err := range errs {
		resp.Rejected = append(resp.Rejected, agentapi.Rejection{Error: err.Error()})
	}
	// New devices are checked against the limit one by one, after the
	// clients and policies of the same batch are in place.
	for _, x := range devices {
		if cur, ok := a.rep.Get(x.rec.Kind, x.rec.ID); !ok || cur.Deleted {
			view, _ := model.NewView(a.rep)
			if !policy.CanAddDevice(view, x.d.ClientID) {
				reject(x.rec, ErrDeviceLimit)
				continue
			}
		}
		changed, err := a.rep.Apply(x.rec)
		if err != nil {
			reject(x.rec, err)
			continue
		}
		if changed {
			resp.Applied++
		}
	}
	// Persist every record: records a revocation dropped leave the
	// database. This also repairs a previous persist failure on retry.
	if err := a.opt.Store.ReplaceRecords(a.rep.Records(), nil); err != nil {
		a.opt.Log.Error("persist records", "err", err)
		resp.Rejected = append(resp.Rejected, agentapi.Rejection{Error: "persist: " + err.Error()})
	}
	if resp.Applied > 0 {
		a.pruneObs()
		a.purgeCompromised()
		a.ps.fanout.Store(true)
		a.trigger()
	}
	return resp
}

// Status reports per-device decisions and whether each device is loaded.
func (a *Agent) Status() agentapi.StatusResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := agentapi.StatusResponse{Devices: map[string]agentapi.DeviceStatus{}}
	for id, d := range a.decisions {
		_, loaded := a.loaded[id]
		ds := agentapi.DeviceStatus{Allowed: d.Allowed, Reason: d.Reason, Loaded: loaded}
		// The enrollment in force (a superseded one, of a device reset
		// since, is not reported: the device waits for its new
		// installation) and whether its invite was used twice.
		t, ok, conflict := a.enrolledAt(id)
		if ok {
			ds.EnrolledAt = &t
		}
		ds.EnrollConflict = conflict
		out.Devices[id] = ds
	}
	return out
}

// Info describes the node.
func (a *Agent) Info() (agentapi.Info, error) {
	pub, err := a.id.Public()
	if err != nil {
		return agentapi.Info{}, err
	}
	a.mu.Lock()
	xv := a.xrayVersion
	a.mu.Unlock()
	return agentapi.Info{
		NodeID:           pub.NodeID,
		NodeKey:          pub.NodeKey,
		RealityPublicKey: pub.RealityPublicKey,
		ClusterID:        pub.ClusterID,
		RootKey:          pub.RootKey,
		AgentVersion:     a.opt.AgentVersion,
		XrayVersion:      xv,
		Features:         a.agentFeatures(),
	}, nil
}

// agentFeatures are announced in /v1/info and in node reports.
func (a *Agent) agentFeatures() []string {
	f := []string{agentapi.FeatureReenroll, agentapi.FeaturePeers}
	if a.obsEnabled() {
		f = append(f, agentapi.FeatureEnrollObs)
	}
	f = append(f, agentapi.FeatureNodeRemoval, agentapi.FeatureRouting)
	if a.opt.AdminVLESSAddr != "" {
		f = append(f, agentapi.FeatureAdminVLESS)
	}
	return f
}

// runtimeStatus returns fields for the health report.
func (a *Agent) runtimeStatus() (up bool, users int, lastPoll time.Time, lastErr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.xrayUp, len(a.loaded), a.lastPoll, a.lastErr
}
