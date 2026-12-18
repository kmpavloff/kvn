package vpnhost

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/nodeprobe"
	"kvn/core/profile"
)

// Server choice and failover (docs/M3.md, 6.1-6.4). The engine runs one
// server; the host moves to another by restarting it. Automatic mode
// (default) moves when the link monitor has confirmed that the current
// server does not answer and another server answers a candidate check;
// never on lost access (the monitor stops then), never back to a "better"
// server while the current one works. A pinned server is never left by
// the host itself.

// Why the engine runs the server it runs (vpn.server events,
// ServerInfo.Reason).
const (
	ReasonStart    = "start"    // the VPN started with it
	ReasonFailover = "failover" // the previous server stopped answering
	ReasonUser     = "user"     // vpn.select
	ReasonProfile  = "profile"  // the previous server left the profile, or its settings changed
	// reasonRules: the same server, new routing rules, DNS settings or
	// local resolvers; not a server change, so no vpn.server event.
	reasonRules = "rules"
)

// Candidate check results (Candidate.State).
const (
	CandidateUp      = "up"
	CandidateDown    = "down"
	CandidateUnknown = "unknown"
)

// switchTimings bound automatic switching.
type switchTimings struct {
	// dwell: after an automatic switch, the earliest next one.
	dwell time.Duration
	// max automatic switches within window; then only a user action (or
	// a link that held for hold) allows another.
	max    int
	window time.Duration
	hold   time.Duration
	// probeTimeout bounds one candidate check.
	probeTimeout time.Duration
}

var defaultSwitchTimings = switchTimings{dwell: 60 * time.Second, max: 3, window: 10 * time.Minute,
	hold: 2 * time.Minute, probeTimeout: 5 * time.Second}

// ServerInfo is vpn.state's "server": the server the engine runs and how
// it came to run it.
type ServerInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Pinned bool   `json:"pinned"`
	// Reason, FromID, FromName, Since: the last change (Reason*
	// constants); From* is the server before it, if it was another one.
	Reason   string    `json:"reason"`
	FromID   string    `json:"from_id,omitempty"`
	FromName string    `json:"from_name,omitempty"`
	Since    time.Time `json:"since"`
}

// Candidate is an entry of vpn.servers.
type Candidate struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	State     string `json:"state"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	// CheckedAt: when it was last checked (absent: never).
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Current   bool       `json:"current"`
}

// ServersResult is the vpn.servers result.
type ServersResult struct {
	Servers []Candidate `json:"servers"`
	// Pinned is the pinned server's ID, "" in automatic mode.
	Pinned string `json:"pinned"`
}

type probeResult struct {
	up      bool
	latency time.Duration
	at      time.Time
}

// session is one VPN run, from vpn.start to vpn.stop, across switches.
type session struct {
	mode, source string
	startedAt    time.Time
	opts         engine.Options
	prof         *profile.Profile
	servers      []profile.Server // the VLESS servers, in profile order

	cur              string // the server the engine runs
	pinned           bool
	reason           string
	fromID, fromName string
	since            time.Time

	// run counts engine starts; a monitor or a switch decided for an
	// older run does nothing.
	run int
	// autoAt: the last automatic switch (the dwell counts from it).
	autoAt time.Time
	// switches: recent automatic switches; latched once there were max
	// of them within the window.
	switches []time.Time
	latched  bool
	// upSince: when the link last went up (unix ns, 0: not up); held: an
	// up period ended after lasting at least the hold time.
	upSince atomic.Int64
	held    atomic.Bool
	hold    time.Duration
	// base: counters of the earlier engine runs.
	base Stats
}

func (s *session) info() *ServerInfo {
	i := &ServerInfo{ID: s.cur, Pinned: s.pinned, Reason: s.reason, FromID: s.fromID, FromName: s.fromName, Since: s.since}
	if k := find(s.servers, s.cur); k >= 0 {
		i.Name = s.servers[k].Name
	}
	return i
}

func (s *session) nameOf(id string) string {
	if k := find(s.servers, id); k >= 0 {
		return s.servers[k].Name
	}
	return ""
}

// linkChanged follows the monitor's states for the hold rule.
func (s *session) linkChanged(state string) {
	now := time.Now().UnixNano()
	if state == LinkUp {
		s.upSince.CompareAndSwap(0, now)
		return
	}
	if up := s.upSince.Swap(0); up != 0 && time.Duration(now-up) >= s.hold {
		s.held.Store(true)
	}
}

func vlessServers(p *profile.Profile) []profile.Server {
	var out []profile.Server
	for _, s := range p.Servers {
		if s.Protocol == profile.ProtocolVLESS && s.VLESS != nil && s.ID != "" {
			out = append(out, s)
		}
	}
	return out
}

func find(servers []profile.Server, id string) int {
	for i, s := range servers {
		if s.ID == id {
			return i
		}
	}
	return -1
}

// withFirst is the profile with the server id first (the engine connects
// to the first VLESS server), as JSON.
func withFirst(p *profile.Profile, id string) string {
	q := *p
	q.Servers = make([]profile.Server, 0, len(p.Servers))
	for _, s := range p.Servers {
		if s.ID == id {
			q.Servers = append(q.Servers, s)
		}
	}
	for _, s := range p.Servers {
		if s.ID != id {
			q.Servers = append(q.Servers, s)
		}
	}
	b, _ := q.JSON()
	return string(b)
}

// single is the profile with only srv, as JSON (a candidate check). The
// check only dials through the tunnel (the proxy outbound, whatever the
// rules say), so the routing rules are left out: a short tunnel does not
// build matchers for large lists.
func single(p *profile.Profile, srv profile.Server) string {
	q := *p
	q.Servers = []profile.Server{srv}
	q.Routing = profile.Routing{}
	b, _ := q.JSON()
	return string(b)
}

func (h *Host) startMonitorLocked(s *session) {
	p := h.reqProber
	if s.source == SourceEnrolled {
		p = h.prober
	}
	if p == nil {
		return
	}
	run, eng := s.run, h.eng
	h.mon.Store(newMonitor(h.timings, h.foreground.Load(),
		func(ctx context.Context) ProbeResult { return p(ctx, eng) },
		func() time.Time { return time.UnixMilli(eng.LastAnswer()) },
		func(state string) {
			s.linkChanged(state)
			h.emit("vpn.link", map[string]string{"state": state})
		},
		func(ctx context.Context) (bool, time.Duration) { return h.onDown(ctx, run) }))
}

func (h *Host) emitServerLocked(s *session, reason string) {
	i := s.info()
	if reason == "" {
		reason = i.Reason
	}
	ev := map[string]any{"id": i.ID, "name": i.Name, "pinned": i.Pinned, "reason": reason, "since": i.Since}
	if reason == i.Reason && i.FromID != "" {
		ev["from_id"], ev["from_name"] = i.FromID, i.FromName
	}
	h.emit("vpn.server", ev)
}

// onDown is the monitor's hook: the current server does not answer.
// It moves to another server that answers, if the rules allow.
func (h *Host) onDown(ctx context.Context, run int) (bool, time.Duration) {
	h.mu.Lock()
	s := h.sess
	if s == nil || s.run != run || s.pinned || len(s.servers) < 2 {
		h.mu.Unlock()
		return false, 0
	}
	now := time.Now()
	if s.held.Swap(false) {
		s.switches, s.latched = nil, false
	} else if up := s.upSince.Load(); up != 0 && now.Sub(time.Unix(0, up)) >= h.sw.hold {
		s.switches, s.latched = nil, false
	}
	if !s.autoAt.IsZero() {
		if wait := h.sw.dwell - now.Sub(s.autoAt); wait > 0 {
			h.mu.Unlock()
			return false, wait
		}
	}
	recent := s.switches[:0]
	for _, t := range s.switches {
		if now.Sub(t) < h.sw.window {
			recent = append(recent, t)
		}
	}
	s.switches = recent
	if s.latched || len(recent) >= h.sw.max {
		s.latched = true
		h.mu.Unlock()
		return false, 0
	}
	prof, cands, cur := s.prof, append([]profile.Server(nil), s.servers...), s.cur
	h.mu.Unlock()

	id := h.pick(ctx, prof, cands, cur)
	if id == "" {
		return false, 0
	}
	return h.switchTo(run, id, ReasonFailover), 0
}

// switchTo restarts the engine of run with server id.
func (h *Host) switchTo(run int, id, reason string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sess
	if s == nil || s.run != run {
		return false
	}
	return h.restartLocked(s, id, reason) == nil
}

// restartLocked stops the engine and starts it again with server id and
// the same options (TUN: the same descriptor, which the engine
// duplicates). If the engine does not start with id, it goes back to the
// server it ran.
func (h *Host) restartLocked(s *session, id, reason string) error {
	from := s.cur
	if m := h.mon.Swap(nil); m != nil {
		m.close()
	}
	s.base = s.base.add(stats(h.eng.Stats()))
	h.switching.Store(true)
	h.eng.Stop()
	err := h.eng.Start(withFirst(s.prof, id), &s.opts)
	if err != nil && id != from && find(s.servers, from) >= 0 {
		if h.eng.Start(withFirst(s.prof, from), &s.opts) == nil {
			id = from
		}
	}
	h.switching.Store(false)
	s.run++
	s.upSince.Store(0)
	s.held.Store(false)
	if h.eng.State() != engine.StateRunning {
		h.emit("vpn.state", map[string]string{"state": stateNames[h.eng.State()], "message": h.eng.LastError()})
		return err
	}
	now := time.Now().UTC()
	if id != from || reason == ReasonProfile {
		s.cur, s.reason, s.since = id, reason, now
		s.fromID, s.fromName = "", ""
		if id != from {
			s.fromID, s.fromName = from, s.nameOf(from)
		}
	}
	switch reason {
	case ReasonFailover:
		s.autoAt = now
		s.switches = append(s.switches, now)
	case ReasonProfile:
		s.autoAt = now
	}
	h.startMonitorLocked(s)
	if reason != reasonRules {
		h.emitServerLocked(s, "")
	}
	return err
}

// pick checks the servers other than cur and returns the first that
// answers ("" if none does). The current server is not checked: the
// monitor has just found it silent, and staying on it is what happens
// anyway when no other answers (the monitor keeps checking it).
func (h *Host) pick(ctx context.Context, prof *profile.Profile, cands []profile.Server, cur string) string {
	var others []profile.Server
	for _, c := range cands {
		if c.ID != cur {
			others = append(others, c)
		}
	}
	if len(others) == 0 {
		return ""
	}
	h.mu.Lock()
	seq := h.sequential
	h.mu.Unlock()
	if seq {
		for _, c := range others {
			if ctx.Err() != nil {
				return ""
			}
			if h.check(ctx, prof, c) {
				return c.ID
			}
		}
		return ""
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		id string
		ok bool
	}
	ch := make(chan res, len(others))
	won := atomic.Bool{}
	for _, c := range others {
		go func() {
			pctx, pcancel := context.WithTimeout(ctx, h.sw.probeTimeout)
			d, err := h.candidate(pctx, single(prof, c))
			pcancel()
			if err == nil {
				h.record(c.ID, true, d)
			} else if !won.Load() && ctx.Err() == nil {
				h.record(c.ID, false, 0)
			}
			ch <- res{c.ID, err == nil}
		}()
	}
	winner := ""
	for range others {
		r := <-ch
		if r.ok && winner == "" {
			winner = r.id
			won.Store(true)
			cancel()
		}
	}
	return winner
}

// check checks one server and records the result.
func (h *Host) check(ctx context.Context, prof *profile.Profile, srv profile.Server) bool {
	pctx, cancel := context.WithTimeout(ctx, h.sw.probeTimeout)
	d, err := h.candidate(pctx, single(prof, srv))
	cancel()
	if err != nil && ctx.Err() != nil {
		return false // cancelled from outside: no verdict
	}
	h.record(srv.ID, err == nil, d)
	return err == nil
}

// ResetServers forgets the results of the candidate checks: the full core
// calls it when another access (another network, with other servers)
// becomes active, so no check of one access shows in another's list.
func (h *Host) ResetServers() {
	h.resMu.Lock()
	h.results = map[string]probeResult{}
	h.resMu.Unlock()
}

func (h *Host) record(id string, up bool, d time.Duration) {
	h.resMu.Lock()
	h.results[id] = probeResult{up: up, latency: d, at: time.Now().UTC()}
	h.resMu.Unlock()
}

// Select sets the mode: "" automatic, else the server with that ID pinned.
// With the VPN running it takes effect at once: a pinned server other
// than the current one is switched to; automatic with a silent link
// checks the link now (and moves on if it is still silent). A user's
// choice lifts the limits of automatic switching.
func (h *Host) Select(id string) (*Status, error) {
	h.mu.Lock()
	s := h.sess
	pf := h.profileFn
	if id != "" {
		var servers []profile.Server
		if s != nil {
			servers = s.servers
		} else if pf != nil {
			if pj, _, err := pf(&StartRequest{}); err == nil {
				if p, err := profile.Parse([]byte(pj)); err == nil {
					servers = vlessServers(p)
				}
			}
		}
		if (s != nil || servers != nil) && find(servers, id) < 0 {
			h.mu.Unlock()
			return nil, callapi.Errorf(callapi.CodeBadRequest, "server %q is not in the profile", id)
		}
	}
	if err := h.pins.SetPinned(id); err != nil {
		h.mu.Unlock()
		return nil, err
	}
	var recheck *monitor
	if s != nil {
		s.switches, s.latched, s.autoAt = nil, false, time.Time{}
		s.pinned = id != ""
		switch {
		case id != "" && id != s.cur:
			if err := h.restartLocked(s, id, ReasonUser); err != nil {
				st := h.statusLocked()
				h.mu.Unlock()
				return st, callapi.Errorf(CodeStart, "%v", err)
			}
		default:
			h.emitServerLocked(s, ReasonUser)
			if m := h.mon.Load(); id == "" && m != nil && m.linkState() == LinkDown {
				recheck = m
			}
		}
	}
	st := h.statusLocked()
	h.mu.Unlock()
	if recheck != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
			defer cancel()
			recheck.check(ctx)
		}()
	}
	return st, nil
}

// UpdateProfile gives a running VPN its new profile (the full core calls
// it whenever the device's profile changes). New servers become
// candidates; the current one, if it left the profile, is left at once
// for another that answers (or, if none does, the first); if only its
// settings changed, the engine restarts with them. A pinned server that
// left the profile ends the pin.
func (h *Host) UpdateProfile(profileJSON string) error {
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return callapi.Errorf(callapi.CodeBadRequest, "invalid profile: %v", err)
	}
	servers := vlessServers(p)
	if len(servers) == 0 {
		return callapi.Errorf(callapi.CodeBadRequest, "invalid profile: no vless server")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sess
	if s == nil {
		return nil
	}
	var old *profile.Server
	if k := find(s.servers, s.cur); k >= 0 {
		o := s.servers[k]
		old = &o
	}
	sameRules := reflect.DeepEqual(s.prof.Routing, p.Routing) && reflect.DeepEqual(s.prof.DNS, p.DNS)
	s.prof, s.servers = p, servers
	k := find(servers, s.cur)
	if s.pinned && k < 0 {
		s.pinned = false
		h.pins.SetPinned("")
	}
	switch {
	case k >= 0 && old != nil && reflect.DeepEqual(old.VLESS, servers[k].VLESS):
		if sameRules {
			return nil
		}
		// Only the rules changed: the engine restarts with the same server
		// in the same TUN (docs/M5.md, 11).
		return h.restartLocked(s, s.cur, reasonRules)
	case k >= 0:
		return h.restartLocked(s, s.cur, ReasonProfile)
	}
	run := s.run
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), h.sw.probeTimeout+time.Second)
		id := h.pick(ctx, p, servers, "")
		cancel()
		if id == "" {
			id = servers[0].ID
		}
		h.switchTo(run, id, ReasonProfile)
	}()
	return nil
}

// SetDirectDNS sets the local resolvers of a running VPN (vpn.update
// direct_dns, engine.Options.DirectDNS form) and restarts the engine with
// them if they changed and the profile has split routing.
func (h *Host) SetDirectDNS(dd string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sess
	if s == nil || s.opts.DirectDNS == dd {
		return nil
	}
	s.opts.DirectDNS = dd
	if !s.prof.Routing.Split() {
		return nil
	}
	return h.restartLocked(s, s.cur, reasonRules)
}

// SetTunFd moves a running TUN-mode engine to a new descriptor (vpn.update
// tun_fd): the platform established a new interface (Android: other
// per-app lists, which only a new interface can change) and the engine
// restarts on it with the same server and profile, without vpn.server or
// vpn.state events (for the platform and the UI the VPN never stopped).
// The engine reads a duplicate: the caller keeps fd and closes the old
// one afterwards. A stopped VPN is not an error (nothing to move); a
// proxy-mode one is bad_request. If the engine does not start on fd, the
// VPN is stopped and vpn.state says failed, as with a failed switch.
func (h *Host) SetTunFd(fd int32) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sess
	if s == nil {
		return nil
	}
	if s.opts.Mode != engine.ModeTUN {
		return callapi.Errorf(callapi.CodeBadRequest, "tun_fd needs a VPN in tun mode")
	}
	if s.opts.TunFd == fd {
		return nil
	}
	s.opts.TunFd = fd
	if err := h.restartLocked(s, s.cur, reasonRules); err != nil {
		return callapi.Errorf(CodeStart, "%v", err)
	}
	return nil
}

// UpdateRequestProfile is vpn.update: a new profile for a VPN started
// with a profile from the request (the Apple extension, after the app
// handed it a changed profile).
func (h *Host) UpdateRequestProfile(profileJSON string) error {
	h.mu.Lock()
	s := h.sess
	h.mu.Unlock()
	if s == nil {
		return nil
	}
	if s.source != SourceRequest {
		return callapi.Errorf(callapi.CodeBadRequest, "the VPN runs the enrolled profile, which follows the device's state")
	}
	return h.UpdateProfile(profileJSON)
}

// Servers lists the servers of the running VPN's profile (while stopped:
// the profile vpn.start would use, if the surface has one) with the
// result of their last check; with probe it checks them all now (each in
// a short tunnel of its own; the running VPN is not touched).
func (h *Host) Servers(ctx context.Context, probe bool) (*ServersResult, error) {
	h.mu.Lock()
	var prof *profile.Profile
	cur := ""
	if s := h.sess; s != nil {
		prof, cur = s.prof, s.cur
	}
	pf, seq := h.profileFn, h.sequential
	h.mu.Unlock()
	out := &ServersResult{Servers: []Candidate{}}
	if prof == nil && pf != nil {
		pj, _, err := pf(&StartRequest{})
		if err != nil {
			if codeOf(err) == CodeNoProfile {
				return out, nil
			}
			return nil, err
		}
		if prof, err = profile.Parse([]byte(pj)); err != nil {
			return nil, err
		}
	}
	if prof == nil {
		return out, nil
	}
	servers := vlessServers(prof)
	if probe {
		if seq {
			for _, srv := range servers {
				h.check(ctx, prof, srv)
			}
		} else {
			done := make(chan struct{}, len(servers))
			for _, srv := range servers {
				go func() { h.check(ctx, prof, srv); done <- struct{}{} }()
			}
			for range servers {
				<-done
			}
		}
	}
	out.Pinned, _ = h.pins.Pinned()
	h.resMu.Lock()
	defer h.resMu.Unlock()
	for _, srv := range servers {
		c := Candidate{ID: srv.ID, Name: srv.Name, State: CandidateUnknown, Current: srv.ID == cur}
		if r, ok := h.results[srv.ID]; ok {
			at := r.at
			c.CheckedAt = &at
			c.State = CandidateDown
			if r.up {
				c.State, c.LatencyMs = CandidateUp, max(r.latency.Milliseconds(), 1)
			}
		}
		out.Servers = append(out.Servers, c)
	}
	return out, nil
}

// EngineProber is a Prober for a surface without the device key (the
// Apple extension): the node answers an empty request through the running
// tunnel (nodeprobe). It cannot tell lost access from a dead node: a
// paused device's tunnel carries nothing, so that is "down" here, and no
// other server answers either (the pause reaches every node); the app,
// which has the key, checks access.
func EngineProber(ctx context.Context, e *engine.Engine) ProbeResult {
	if _, err := nodeprobe.Through(ctx, e.DialContext); err != nil {
		return ProbeDown
	}
	return ProbeUp
}
