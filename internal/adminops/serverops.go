package adminops

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
	"kvn/internal/version"
	"kvn/internal/xraydist"
)

// Server operations of the admin (docs/M3.md, 7.2-7.5): change a node's
// status, remove a node, upgrade the agents.

// Codes of the server operations.
const (
	// CodeLastServer: the change would leave the clients without an
	// active server; repeat it with Force.
	CodeLastServer = "last_server"
	// CodeNodeRemoved: the node was removed from the cluster.
	CodeNodeRemoved = "node_removed"
	// CodeAgentNewer: the server runs a newer agent than this kvn has.
	CodeAgentNewer = "agent_newer"
)

// target is a node an operation is about: a server of the home, or a node
// of the records the home cannot log in to (srv nil).
type target struct {
	srv    *admin.Server
	nodeID string
	name   string
}

// findTarget resolves ref: a server of the home by name, else a node of
// the records by name or ID (live, or removed but still in the home).
func (a *Admin) findTarget(c *cluster, ref string) (target, error) {
	for i := range c.servers {
		if s := &c.servers[i]; s.Name == ref {
			return target{srv: s, nodeID: s.NodeID, name: s.Name}, nil
		}
	}
	v := c.view()
	if n, ok := v.Nodes[ref]; ok {
		return target{nodeID: ref, name: n.Name}, nil
	}
	var found []string
	for id, n := range v.Nodes {
		if n.Name == ref {
			found = append(found, id)
		}
	}
	if len(found) == 0 {
		// A removed node, by ID or by the name in its tombstone (e.g. to
		// mark it compromised later).
		for _, r := range c.rep.Records() {
			if r.Kind != model.KindNode || !r.Deleted {
				continue
			}
			ts, _ := model.DecodeNodeTombstone(r)
			if r.ID == ref {
				name := ref
				if ts != nil && ts.Name != "" {
					name = ts.Name
				}
				return target{nodeID: ref, name: name}, nil
			}
			if ts != nil && ts.Name == ref {
				found = append(found, r.ID)
			}
		}
	}
	switch len(found) {
	case 1:
		return target{nodeID: found[0], name: ref}, nil
	case 0:
		return target{}, errorf(CodeNotFound, "no server %q", ref)
	}
	return target{}, errorf(CodeAmbiguous, "server name %q is ambiguous; use the node ID", ref)
}

// activeServers counts the active nodes with VLESS settings: the servers
// clients get first.
func activeServers(v *model.View) int {
	n := 0
	for _, x := range v.Nodes {
		if x.Status == model.NodeActive && x.VLESS != nil {
			n++
		}
	}
	return n
}

// lastActive reports whether node is the only active node with VLESS.
func lastActive(v *model.View, node string) bool {
	n := v.Nodes[node]
	return n != nil && n.Status == model.NodeActive && n.VLESS != nil && activeServers(v) == 1
}

// ServerSet changes a server's status (kvn server set, docs/M3.md 7.2):
// active; excluded (stays in the cluster and the exchange, not handed to
// clients, apps move off it at once); retiring (handed to clients as the
// last candidate). status may also be "disabled" (excluded) or "draining"
// (retiring). Taking the last active server out needs force.
func (a *Admin) ServerSet(ctx context.Context, ref, status string, force bool) (*ServerInfo, error) {
	st, ok := model.ParseNodeStatus(status)
	if !ok {
		return nil, errorf(CodeBadRequest, "server set: status must be active, excluded (disabled) or retiring (draining)")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	t, err := a.findTarget(c, ref)
	if err != nil {
		return nil, err
	}
	v := c.view()
	n := v.Nodes[t.nodeID]
	if n == nil {
		return nil, errorf(CodeNodeRemoved, "server %s was removed from the cluster", t.name)
	}
	info := &ServerInfo{Name: t.name, NodeID: t.nodeID, Status: st, Address: n.Address, Managed: t.srv != nil}
	if t.srv != nil {
		info.Host, info.Port = t.srv.Host, t.srv.SSHPort
	}
	if n.VLESS != nil {
		info.VLESSPort, info.SNI = n.VLESS.Port, n.VLESS.SNI
	}
	if n.Status == st {
		c.logf("%s is already %s", t.name, st)
		return info, nil
	}
	if st != model.NodeActive && lastActive(v, t.nodeID) && !force {
		return nil, errorf(CodeLastServer, "%s is the only active server: clients would be left without a server they get first; repeat with --force", t.name)
	}
	next := *n
	next.Status = st
	rec, err := c.sign(model.KindNode, t.nodeID, next, false)
	if err != nil {
		return nil, err
	}
	if err := c.commit(ctx, rec); err != nil {
		return nil, err
	}
	return info, nil
}

// ServerRemoveRequest removes a server from the cluster.
type ServerRemoveRequest struct {
	// Name of the server (or a node of the records by name or ID).
	Name string
	// Compromised: the server may have been broken into (docs/M3.md 7.3):
	// its tombstone carries no key, so its counters, reports and
	// enrollment observations are dropped everywhere and no longer
	// accepted, and the node-to-node credential is replaced.
	Compromised bool
	// KeepFiles leaves kvn installed on the server; by default it is
	// uninstalled if the server is reachable.
	KeepFiles bool
	// Force allows removing the last active server.
	Force bool
}

// ServerRemoveResult describes a removal.
type ServerRemoveResult struct {
	Name        string `json:"name"`
	NodeID      string `json:"node_id"`
	Compromised bool   `json:"compromised"`
	// Uninstalled: kvn was removed from the server.
	Uninstalled bool `json:"uninstalled"`
	// Warnings: what could not be done (the server was not reachable,
	// uninstall failed) — the removal itself stands.
	Warnings []string `json:"warnings"`
	// Devices is the number of devices whose credentials the removed node
	// knew (with Compromised: those to reissue).
	Devices int `json:"devices"`
}

const uninstallCmd = "systemctl disable --now kvn-agent.service kvn-xray.service kvn-firewall.service 2>/dev/null; " +
	"rm -f /etc/systemd/system/kvn-agent.service /etc/systemd/system/kvn-xray.service /etc/systemd/system/kvn-firewall.service; " +
	"systemctl daemon-reload; nft delete table inet kvn 2>/dev/null; rm -rf /usr/local/lib/kvn /etc/kvn /var/lib/kvn"

// ServerRemove removes a server from the cluster (kvn server remove,
// docs/M3.md 7.3). It signs the node's tombstone with its name and node
// key (Compromised: without the key, and a new peering record), delivers
// it to every other server it reaches (the others get it in the exchange)
// and to the removed server itself, uninstalls kvn from the removed server
// if it is reachable (unless KeepFiles) and drops it from the home. It
// works when the removed server is unreachable: it stops serving as soon
// as it hears of its removal from any server.
func (a *Admin) ServerRemove(ctx context.Context, req ServerRemoveRequest) (*ServerRemoveResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	t, err := a.findTarget(c, req.Name)
	if err != nil {
		return nil, err
	}
	res := &ServerRemoveResult{Name: t.name, NodeID: t.nodeID, Compromised: req.Compromised, Warnings: []string{}}
	warn := func(format string, x ...any) {
		msg := fmt.Sprintf(format, x...)
		res.Warnings = append(res.Warnings, msg)
		c.logf("warning: %s", msg)
	}
	v := c.view()
	res.Devices = len(v.Devices)
	if lastActive(v, t.nodeID) && !req.Force {
		return nil, errorf(CodeLastServer, "%s is the only active server: clients would be left without servers; repeat with --force", t.name)
	}
	// The tombstone: name and key, or the mark of a compromised node.
	var recs []state.Record
	prev, hadRec := c.rep.Get(model.KindNode, t.nodeID)
	old, _ := model.DecodeNodeTombstone(prev)
	switch {
	case hadRec && prev.Deleted && (!req.Compromised || old != nil && old.Compromised):
		c.logf("%s was already removed from the cluster", t.name)
	default:
		ts := model.NodeTombstone{Name: t.name}
		if n := v.Nodes[t.nodeID]; n != nil {
			ts.NodeKey = n.NodeKey
		} else if old != nil {
			ts.NodeKey = old.NodeKey
		}
		if req.Compromised {
			ts.NodeKey, ts.Compromised = nil, true
		}
		rec, err := c.sign(model.KindNode, t.nodeID, ts, true)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
		if req.Compromised {
			// A new node-to-node credential: the node knew the old one.
			// Changing the peer user restarts xray once on every node.
			p, err := c.sign(model.KindPeering, c.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false)
			if err != nil {
				return nil, err
			}
			recs = append(recs, p)
		}
	}
	// How to log in to it goes too (docs/ADMINS.md, 4.5).
	if r, ok := c.rep.Get(model.KindServerSSH, t.nodeID); ok && !r.Deleted {
		rec, err := c.sign(model.KindServerSSH, t.nodeID, nil, true)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}

	// Deliver to every other server; the removed one gets its tombstone
	// only (never the new peering record).
	var self *Session
	others := c.sessions[:0:0]
	for _, s := range c.sessions {
		if s.Server.NodeID == t.nodeID {
			self = s
		} else {
			others = append(others, s)
		}
	}
	without := func(list []admin.Server) []admin.Server {
		out := list[:0:0]
		for _, s := range list {
			if s.NodeID != t.nodeID {
				out = append(out, s)
			}
		}
		return out
	}
	c.sessions, c.servers, c.remote = others, without(c.servers), without(c.remote)
	if self != nil {
		defer func() { c.sessions = append(c.sessions, self) }()
	}
	if len(recs) > 0 {
		if len(c.all()) == 0 {
			if err := a.Home.SaveReplica(c.rep); err != nil {
				return nil, err
			}
		} else if err := c.commit(ctx, recs...); err != nil {
			// Saved locally; the next command delivers it.
			warn("%v", err)
		}
	}
	if self != nil && len(recs) > 0 {
		if _, err := self.API.Apply(ctx, agentapi.ApplyRequest{Records: recs[:1]}); err != nil {
			warn("%s did not take its removal: %v", t.name, err)
		}
	}

	switch {
	case req.KeepFiles:
	case self == nil && t.srv != nil:
		warn("%s is not reachable: kvn stays installed there; it stops serving when it hears of its removal from another server", t.name)
	case self != nil && t.srv == nil:
		warn("this home cannot log in to %s over SSH: kvn stays installed there; it has stopped serving", t.name)
	case self != nil:
		// Uninstalling needs root on the host: over SSH, also when the
		// session went inside VLESS.
		run := self.Run
		if run == nil {
			ss, err := a.shell(ctx, *t.srv)
			if err != nil {
				warn("uninstall from %s failed: cannot log in over SSH: %v", t.name, err)
				break
			}
			defer ss.Close()
			run = ss.Run
		}
		// Its admin SSH keys follow the records first, as on every login
		// (a revoked co-owner's line goes); kvn's own lines stay otherwise.
		if _, current, err := a.Home.ClusterSSH(); err == nil {
			if _, _, err := syncKeys(ctx, &Session{Run: run}, current, wantedSSHLines(c.rep)); err != nil {
				c.logf("warning: %s: admin SSH keys not updated: %v", t.name, err)
			}
		}
		if _, err := run(ctx, uninstallCmd); err != nil {
			warn("uninstall from %s failed: %v", t.name, err)
		} else {
			res.Uninstalled = true
			c.logf("kvn removed from %s (SSH hardening, fail2ban and the SSH keys of the admins were left in place)", t.name)
		}
	}
	if t.srv != nil {
		if err := a.Home.RemoveServer(t.srv.Name); err != nil {
			return nil, err
		}
	}
	if req.Compromised {
		c.logf("%s knew the credentials of all %d device(s): give each app a new link with \"kvn device invite DEVICE --reset\";"+
			" for routers and other static links revoke the device and add it again", t.name, res.Devices)
		c.logf("enrollments accepted only by %s are gone on the other servers; those apps need a new link anyway", t.name)
	}
	return res, nil
}

// ServerUpgradeRequest names the servers whose agents to upgrade.
type ServerUpgradeRequest struct {
	Names []string
	All   bool
}

// ServerUpgradeResult tells how far an upgrade got.
type ServerUpgradeResult struct {
	Upgraded []string `json:"upgraded"`
	// Failed is the server the upgrade stopped at ("" if none).
	Failed string `json:"failed,omitempty"`
	// NotStarted are the servers after it, left as they were.
	NotStarted []string `json:"not_started"`
}

// DefaultUpgradeSyncTimeout bounds the wait for a server's neighbours to
// be in sync after its upgrade (docs/M3.md, 7.5).
const DefaultUpgradeSyncTimeout = 2 * time.Minute

const peersTitle = "Wait for the neighbours to sync"

// ServerUpgrade upgrades the agent (and xray) of servers one by one (kvn
// server upgrade, docs/M3.md 7.5): with the installer's steps that install
// them (provision.Upgrade, no system packages), then it waits until the
// agent answers, xray runs and the server's exchange with each neighbour
// is in sync (a round after the upgrade with equal digests, at most
// UpgradeSyncTimeout), and stops at the first failure. Neighbours that the
// admin could not read at the start, or whose agents do not exchange
// (before M3), are not waited for. Step events carry the server's name.
// On failure the result says how far it got, with the error.
func (a *Admin) ServerUpgrade(ctx context.Context, req ServerUpgradeRequest) (*ServerUpgradeResult, error) {
	if !req.All && len(req.Names) == 0 {
		return nil, errorf(CodeBadRequest, "server upgrade: name the servers or use --all")
	}
	if err := a.requireSSH("server upgrade"); err != nil {
		return nil, err
	}
	if a.AgentBinary == nil {
		return nil, errorf(CodeAgentBinary, "no kvn-agent binaries configured")
	}
	a.mu.Lock()
	signer, authorized, err := a.Home.ClusterSSH()
	var rootKey ed25519.PublicKey
	if err == nil {
		rootKey, err = a.Home.RootKey()
	}
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	c, err := a.open(ctx, true)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	view := c.view()
	var targets []admin.Server
	if req.All {
		targets = append(targets, c.servers...)
	} else {
		for _, name := range req.Names {
			t, err := a.findTarget(c, name)
			if err != nil {
				c.Close()
				a.mu.Unlock()
				return nil, err
			}
			if t.srv == nil {
				c.Close()
				a.mu.Unlock()
				return nil, errorf(CodeBadRequest, "server %s is not managed from this home (cannot log in to it)", t.name)
			}
			targets = append(targets, *t.srv)
		}
	}
	// Who to wait for: the servers read now whose agents exchange.
	exchanging := map[string]bool{}
	for _, s := range c.sessions {
		if info, err := s.API.Info(ctx); err == nil && info.Has(agentapi.FeaturePeers) {
			exchanging[s.Server.NodeID] = true
		}
	}
	// How to log in to them, for the other admins (docs/ADMINS.md, 4.4).
	if recs, err := c.serverSSHRecords(targets...); err != nil {
		c.logf("warning: %v", err)
	} else {
		c.deliver(ctx, recs)
	}
	records := c.rep.Missing(nil)
	c.Close()
	a.mu.Unlock()
	for _, t := range targets {
		n := view.Nodes[t.NodeID]
		if n == nil {
			return nil, errorf(CodeNodeRemoved, "server %s has no node record (removed?); not upgraded", t.Name)
		}
	}

	res := &ServerUpgradeResult{Upgraded: []string{}, NotStarted: []string{}}
	upgrade := a.Upgrade
	if upgrade == nil {
		upgrade = provision.Upgrade
	}
	xray := a.xray()
	rep := reporter(ctx)
	for i, t := range targets {
		logf(ctx, "upgrading %s (%d of %d)", t.Name, i+1, len(targets))
		step := func(ev provision.Event) { ev.Server = t.Name; rep.Step(ev) }
		err := a.upgradeOne(ctx, t, view.Nodes[t.NodeID], upgrade, xray, signer, authorized, rootKey, records, exchanging, step)
		if err != nil {
			res.Failed = t.Name
			for _, rest := range targets[i+1:] {
				res.NotStarted = append(res.NotStarted, rest.Name)
			}
			msg := fmt.Sprintf("upgrade stopped at %s: %v", t.Name, err)
			if len(res.Upgraded) > 0 {
				msg += "; upgraded: " + strings.Join(res.Upgraded, ", ")
			}
			if len(res.NotStarted) > 0 {
				msg += "; not started: " + strings.Join(res.NotStarted, ", ")
			}
			code := CodeOf(err)
			if code == "" {
				code = "failed"
			}
			if code == "failed" {
				return res, fmt.Errorf("%s", msg)
			}
			return res, &Error{Code: code, Err: fmt.Errorf("%s", msg)}
		}
		a.syncKeysAfter(ctx, t)
		res.Upgraded = append(res.Upgraded, t.Name)
	}
	return res, nil
}

func (a *Admin) upgradeOne(ctx context.Context, srv admin.Server, node *model.Node,
	upgrade func(context.Context, provision.Config) (*provision.Result, error), xray *xraydist.Source,
	signer ssh.Signer, authorized []byte, rootKey ed25519.PublicKey, records []state.Record, exchanging map[string]bool,
	step func(provision.Event)) error {
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(srv.HostKey))
	if err != nil {
		return fmt.Errorf("%s: bad pinned host key: %w", srv.Name, err)
	}
	src := *xray
	src.Bytes = reporter(ctx).Download
	cfg := provision.Config{
		Target:        sshx.Target{Host: srv.Host, Port: srv.SSHPort, User: "root"},
		ClusterKey:    signer,
		AuthorizedKey: authorized,
		HostKey:       ssh.FixedHostKey(hk),
		RootKey:       rootKey,
		AgentBinary:   a.AgentBinary,
		XrayBinary: func(ctx context.Context, goarch string, progress func(string)) ([]byte, error) {
			b, err := src.NodeBinary(ctx, goarch, progress)
			if err != nil && ctx.Err() == nil {
				return nil, &Error{Code: CodeXrayUnavailable, Err: err}
			}
			return b, err
		},
		Records:  func(agentapi.Public) ([]state.Record, error) { return records, nil },
		NodeID:   srv.NodeID,
		Progress: step,
	}
	if node.VLESS != nil {
		cfg.VLESSPort, cfg.SNI = node.VLESS.Port, node.VLESS.SNI
	}
	if _, err := upgrade(ctx, cfg); err != nil {
		if errors.Is(err, provision.ErrAgentNewer) {
			return &Error{Code: CodeAgentNewer, Err: err}
		}
		return err
	}
	return a.waitPeers(ctx, srv, exchanging, step)
}

// waitPeers waits until srv's exchange with each neighbour it should
// exchange with (in want, not itself) had a successful round after now
// with equal digests.
func (a *Admin) waitPeers(ctx context.Context, srv admin.Server, want map[string]bool, step func(provision.Event)) error {
	ev := func(st provision.Status, id, msg string, kv ...string) {
		e := provision.Event{Step: "peers", Title: peersTitle, Status: st, Message: msg, MessageID: id}
		if len(kv) > 0 {
			e.MessageArgs = map[string]string{}
			for i := 0; i+1 < len(kv); i += 2 {
				e.MessageArgs[kv[i]] = kv[i+1]
			}
		}
		step(e)
	}
	step(provision.Event{Step: "peers", Title: peersTitle, Status: provision.Running})
	timeout := a.UpgradeSyncTimeout
	if timeout == 0 {
		timeout = DefaultUpgradeSyncTimeout
	}
	deadline := time.Now().Add(timeout)
	var since time.Time // the node's clock when the wait began
	pending := []string{}
	lastErr := ""
	reported := ""
	// One session for the whole wait while it works (inside VLESS or over
	// SSH, as any session): the agent and xray restart during the upgrade,
	// so a failed call drops it and the next poll connects again.
	var s *Session
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	for {
		pending, lastErr = pending[:0], ""
		var err error
		if s == nil {
			s, err = a.connect(ctx, srv)
		}
		if err == nil {
			var h *agentapi.Health
			h, err = s.API.Health(ctx)
			if err != nil {
				s.Close()
				s = nil
			}
			if err == nil {
				if since.IsZero() {
					since = h.Time
				}
				checked := 0
				for _, p := range h.Peers {
					if !want[p.NodeID] || p.NodeID == srv.NodeID {
						continue
					}
					checked++
					if !p.InSync || p.Error != "" || p.LastSync.Before(since) {
						pending = append(pending, p.Name)
					}
				}
				if !h.XrayRunning {
					err = fmt.Errorf("xray is not running")
				} else if len(pending) == 0 {
					if checked == 0 {
						ev(provision.Skipped, "peers.none", "no neighbours to wait for")
					} else {
						ev(provision.Done, "peers.in_sync", fmt.Sprintf("in sync with %d neighbour(s)", checked),
							"count", fmt.Sprint(checked))
					}
					return nil
				}
			}
		}
		if err != nil {
			lastErr = err.Error()
		}
		if p := strings.Join(pending, ", "); p != "" && p != reported {
			reported = p
			ev(provision.Progress, "peers.waiting", "waiting for "+p, "pending", p)
		}
		if time.Now().After(deadline) {
			if lastErr != "" {
				msg := "the agent did not come back healthy: " + lastErr
				ev(provision.Failed, "peers.unhealthy", msg, "error", lastErr)
				return fmt.Errorf("%s", msg)
			}
			p := strings.Join(pending, ", ")
			msg := fmt.Sprintf("not in sync with %s within %s", p, timeout)
			ev(provision.Failed, "peers.timeout", msg, "pending", p)
			return fmt.Errorf("%s", msg)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.upgradePoll()):
		}
	}
}

func (a *Admin) upgradePoll() time.Duration {
	if a.UpgradeSyncTimeout != 0 && a.UpgradeSyncTimeout < 10*time.Second {
		return 50 * time.Millisecond
	}
	return 2 * time.Second
}

// outdated reports whether the agent of h is older than this kvn: an older
// version, or a feature this kvn's agents announce is missing.
func outdated(h *agentapi.Health) bool {
	if h == nil {
		return false
	}
	if c, ok := version.Compare(h.AgentVersion, version.Version); ok && c < 0 {
		return true
	}
	for _, f := range []string{agentapi.FeatureReenroll, agentapi.FeaturePeers, agentapi.FeatureEnrollObs, agentapi.FeatureNodeRemoval,
		agentapi.FeatureAdminVLESS} {
		if !h.Info.Has(f) {
			return true
		}
	}
	return false
}
