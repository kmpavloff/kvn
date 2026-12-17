package adminops

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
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
)

// DefaultSNI is the default Reality camouflage server name.
const DefaultSNI = "www.samsung.com"

// ServerAddRequest provisions a server over SSH.
type ServerAddRequest struct {
	LoginRequest
	// Name of the server (default: Host).
	Name string
	// Address clients connect to (default: Host).
	Address string
	// VLESSPort (default 443), SNI (default DefaultSNI), Dest (default
	// SNI:443) configure VLESS + Reality.
	VLESSPort int
	SNI       string
	Dest      string
	// SkipUpgrade skips apt-get upgrade (tests).
	SkipUpgrade bool
}

// ServerAddResult describes a provisioned server.
type ServerAddResult struct {
	Name   string `json:"name"`
	NodeID string `json:"node_id"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	// Existing: an installation of this cluster was found and kept
	// (re-adoption).
	Existing bool     `json:"existing"`
	Warnings []string `json:"warnings"`
	// HostKey is the pinned SSH host key fingerprint.
	HostKey string `json:"host_key"`
}

func (r *ServerAddRequest) defaults() {
	r.LoginRequest.defaults()
	if r.Name == "" {
		r.Name = r.Host
	}
	if r.Address == "" {
		r.Address = r.Host
	}
	if r.VLESSPort == 0 {
		r.VLESSPort = 443
	}
	if r.SNI == "" {
		r.SNI = DefaultSNI
	}
	if r.Dest == "" {
		r.Dest = net.JoinHostPort(r.SNI, "443")
	}
}

// ServerAddKey identifies the target of a server add: concurrent adds of
// the same target are refused by the app core.
func (r ServerAddRequest) Key() string {
	r.defaults()
	return net.JoinHostPort(r.Host, fmt.Sprint(r.Port))
}

// ServerAdd provisions a server and adds it to the cluster (kvn server
// add). Step events go to the reporter's Step. Takes minutes; the home is
// locked only around its local changes.
func (a *Admin) ServerAdd(ctx context.Context, req ServerAddRequest) (*ServerAddResult, error) {
	req.defaults()
	if req.Host == "" {
		return nil, errorf(CodeBadRequest, "server add: --host is required")
	}
	if !model.ValidID(req.Name) {
		return nil, errorf(CodeBadRequest, "server add: name may contain only letters, digits, '.', '_' and '-'")
	}
	if err := a.requireSSH("server add"); err != nil {
		return nil, err
	}
	if a.AgentBinary == nil {
		return nil, errorf(CodeAgentBinary, "no kvn-agent binaries configured")
	}

	a.mu.Lock()
	cfg, signer, authorized, rootKey, pinned, err := a.serverAddSetup(req)
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// Host key: the pinned key of a known server, else the given
	// fingerprint, else trust on first use. All connections of this run
	// must present the same key.
	hostKey, pinnedKey := hostKeyCallback(ctx, pinned, req.HostKeyFingerprint, "host key mismatch")

	nodeRecords := func(id agentapi.Public) ([]state.Record, error) {
		if id.ClusterID != cfg.ClusterID {
			return nil, fmt.Errorf("node is in cluster %s, not %s", id.ClusterID, cfg.ClusterID)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		// Reloaded: other operations may have changed the home since the
		// run started.
		c, err := a.open(ctx, false)
		if err != nil {
			return nil, err
		}
		v := c.view()
		if _, ok := v.CompromisedNodes[id.NodeID]; ok {
			// Its node key is distrusted for good (docs/M3.md, 7.3).
			return nil, errorf(CodeNodeRemoved, "node %s was removed as compromised and its key is no longer trusted: "+
				"delete /var/lib/kvn on the server (or reinstall its system) and add it again", id.NodeID)
		}
		shortIDs := []string{model.NewShortID()}
		if old, ok := v.Nodes[id.NodeID]; ok && old.VLESS != nil && len(old.VLESS.ShortIDs) > 0 {
			shortIDs = old.VLESS.ShortIDs
		}
		node := model.Node{
			Name:    req.Name,
			Address: req.Address,
			NodeKey: id.NodeKey,
			Status:  model.NodeActive,
			VLESS: &model.VLESS{
				Port:        req.VLESSPort,
				SNI:         req.SNI,
				Dest:        req.Dest,
				PublicKey:   id.RealityPublicKey,
				ShortIDs:    shortIDs,
				Fingerprint: "chrome",
			},
		}
		if err := node.Validate(id.NodeID); err != nil {
			return nil, err
		}
		if _, ok := v.Nodes[id.NodeID]; !ok || !sameNode(v.Nodes[id.NodeID], &node) {
			if _, err := c.sign(model.KindNode, id.NodeID, node, false); err != nil {
				return nil, err
			}
		}
		if v.Cluster == nil || v.Cluster.Enrollment == nil {
			// The cluster settings, with the enrollment user for
			// invites, travel to the node with its first records.
			if _, err := a.ensureEnrollment(c); err != nil {
				return nil, err
			}
		}
		// The node-to-node credential too (docs/M3.md, 3.2).
		if _, err := c.newPeering(); err != nil {
			return nil, err
		}
		// And how to log in to it, for the other admins (docs/ADMINS.md,
		// 4.4): the host key is pinned by now (the first step).
		if k := pinnedKey(); k != nil {
			if _, err := c.serverSSHRecords(admin.Server{Host: req.Host, SSHPort: req.Port, NodeID: id.NodeID,
				HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}); err != nil {
				return nil, err
			}
		}
		if err := a.Home.SaveReplica(c.rep); err != nil {
			return nil, err
		}
		return c.rep.Missing(nil), nil
	}

	xray := a.xray()
	run := a.Provision
	if run == nil {
		run = provision.Run
	}
	rep := reporter(ctx)
	res, err := run(ctx, provision.Config{
		Target:        sshx.Target{Host: req.Host, Port: req.Port, User: req.User},
		Password:      req.Password,
		LoginKeys:     req.LoginKeys,
		ClusterKey:    signer,
		AuthorizedKey: authorized,
		HostKey:       hostKey,
		RootKey:       rootKey,
		AgentBinary:   a.AgentBinary,
		XrayBinary: func(ctx context.Context, goarch string, progress func(string)) ([]byte, error) {
			src := *xray
			src.Bytes = rep.Download
			b, err := src.NodeBinary(ctx, goarch, progress)
			if err != nil && ctx.Err() == nil {
				return nil, &Error{Code: CodeXrayUnavailable, Err: err}
			}
			return b, err
		},
		VLESSPort:   req.VLESSPort,
		Records:     nodeRecords,
		SNI:         req.SNI,
		SkipUpgrade: req.SkipUpgrade,
		Progress:    rep.Step,
	})
	req.Password = ""
	if err != nil {
		return nil, err
	}
	// Servers are always managed as root with the cluster key (see
	// connect), whatever user was used for the initial login.
	key := pinnedKey()
	srv := admin.Server{
		Name:    req.Name,
		Host:    req.Host,
		SSHPort: req.Port,
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		NodeID:  res.Identity.NodeID,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.Home.PutServer(srv); err != nil {
		return nil, err
	}
	c, err := a.open(ctx, false)
	if err != nil {
		return nil, err
	}
	// Pull whatever the node already had (re-adoption).
	if s, err := a.connect(ctx, srv); err == nil {
		if err := c.sync(ctx, s); err != nil {
			logf(ctx, "warning: sync: %v", err)
		}
		s.Close()
	}
	if err := a.Home.SaveReplica(c.rep); err != nil {
		return nil, err
	}
	a.mu.Unlock()
	// The admins' SSH keys, as on every login (docs/ADMINS.md, 4.3).
	a.syncKeysAfter(ctx, srv)
	a.mu.Lock()
	warnings := res.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	return &ServerAddResult{Name: req.Name, NodeID: res.Identity.NodeID, OS: res.OS, Arch: res.Arch,
		Existing: res.Existing, Warnings: warnings, HostKey: sshx.Fingerprint(key)}, nil
}

func (a *Admin) serverAddSetup(req ServerAddRequest) (cfg *admin.Config, signer ssh.Signer, authorized []byte,
	rootKey []byte, pinned ssh.PublicKey, err error) {
	if cfg, err = a.Home.Config(); err != nil {
		return
	}
	if err = a.requireSSH("server add"); err != nil {
		return
	}
	if signer, authorized, err = a.Home.ClusterSSH(); err != nil {
		return
	}
	if rootKey, err = a.Home.RootKey(); err != nil {
		return
	}
	rep, err := a.Home.Replica()
	if err != nil {
		return
	}
	servers, err := a.serverList(rep)
	if err != nil {
		return
	}
	for _, s := range servers {
		if s.Host == req.Host && s.SSHPort == req.Port {
			if pinned, _, _, _, err = ssh.ParseAuthorizedKey([]byte(s.HostKey)); err != nil {
				return
			}
		}
	}
	return
}

func sameNode(a, b *model.Node) bool {
	if a.Name != b.Name || a.Address != b.Address || a.Status != b.Status || !bytes.Equal(a.NodeKey, b.NodeKey) {
		return false
	}
	if (a.VLESS == nil) != (b.VLESS == nil) {
		return false
	}
	if a.VLESS == nil {
		return true
	}
	x, y := a.VLESS, b.VLESS
	return x.Port == y.Port && x.SNI == y.SNI && x.Dest == y.Dest && x.PublicKey == y.PublicKey &&
		x.Fingerprint == y.Fingerprint && strings.Join(x.ShortIDs, ",") == strings.Join(y.ShortIDs, ",")
}

// AgentBinaryName is the file name of the agent for linux/goarch.
func AgentBinaryName(goarch string) string { return "kvn-agent-linux-" + goarch }

// maxAgentBinary caps a decompressed agent binary.
const maxAgentBinary = 128 << 20

// AgentBinaryFromDir loads kvn-agent-linux-<goarch> from dir, or the
// gzip-compressed kvn-agent-linux-<goarch>.gz (smaller in an app bundle).
func AgentBinaryFromDir(dir, goarch string) ([]byte, error) {
	p := filepath.Join(dir, AgentBinaryName(goarch))
	b, err := os.ReadFile(p)
	if err == nil {
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, gerr := os.Open(p + ".gz")
	if errors.Is(gerr, os.ErrNotExist) {
		return nil, &Error{Code: CodeAgentBinary, Err: fmt.Errorf("agent binary for linux/%s: %w", goarch, err)}
	} else if gerr != nil {
		return nil, gerr
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s.gz: %w", p, err)
	}
	b, err = io.ReadAll(io.LimitReader(zr, maxAgentBinary+1))
	if err != nil {
		return nil, fmt.Errorf("%s.gz: %w", p, err)
	}
	if len(b) > maxAgentBinary {
		return nil, fmt.Errorf("%s.gz: too large", p)
	}
	return b, nil
}

// ServerInfo is a known server with its node record.
type ServerInfo struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	Port   int    `json:"ssh_port"`
	NodeID string `json:"node_id"`
	// Status is the node record's status (active, retiring, excluded) or
	// "missing record".
	Status    string `json:"status"`
	Address   string `json:"address,omitempty"`
	VLESSPort int    `json:"vless_port,omitempty"`
	SNI       string `json:"sni,omitempty"`
	// HostKey is the pinned SSH host key fingerprint.
	HostKey string `json:"host_key"`
	// Managed: this home can log in to the server over SSH (it is in the
	// home's server list). A node of the cluster's records that is not
	// (e.g. not recovered yet after a root recovery, docs/M3.md 7.6) is
	// listed with Managed false and without Host: with the admin channel
	// inside VLESS (M3.6) everyday operations reach it like any server
	// (records, usage, status, set, remove); its agent cannot be upgraded
	// and kvn cannot be uninstalled from it from here.
	Managed bool `json:"managed"`
}

// ServerList lists the known servers (local state only): the home's
// servers, then the live nodes of the records it cannot log in to.
func (a *Admin) ServerList(ctx context.Context) ([]ServerInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, false)
	if err != nil {
		return nil, err
	}
	v := c.view()
	out := []ServerInfo{}
	// c.servers holds the nodes of the server_ssh records too.
	for _, s := range c.servers {
		si := ServerInfo{Name: s.Name, Host: s.Host, Port: s.SSHPort, NodeID: s.NodeID, Status: "missing record", Managed: true}
		if hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey)); err == nil {
			si.HostKey = sshx.Fingerprint(hk)
		}
		if n, ok := v.Nodes[s.NodeID]; ok {
			si.Status = n.Status
			if n.VLESS != nil {
				si.Address, si.VLESSPort, si.SNI = n.Address, n.VLESS.Port, n.VLESS.SNI
			}
		}
		out = append(out, si)
	}
	for _, id := range unmanagedNodes(v, c.servers) {
		n := v.Nodes[id]
		si := ServerInfo{Name: n.Name, NodeID: id, Status: n.Status}
		if n.VLESS != nil {
			si.Address, si.VLESSPort, si.SNI = n.Address, n.VLESS.Port, n.VLESS.SNI
		}
		out = append(out, si)
	}
	return out, nil
}

// unmanagedNodes are the live nodes of v that are not among servers, by
// name then ID.
func unmanagedNodes(v *model.View, servers []admin.Server) []string {
	managed := map[string]bool{}
	for _, s := range servers {
		managed[s.NodeID] = true
	}
	var out []string
	for _, id := range sortedKeys(v.Nodes) {
		if !managed[id] {
			out = append(out, id)
		}
	}
	slices.SortStableFunc(out, func(x, y string) int { return strings.Compare(v.Nodes[x].Name, v.Nodes[y].Name) })
	return out
}

// ServerStatus is the health of one server.
type ServerStatus struct {
	Name string `json:"name"`
	// Problem is "" (healthy), "unreachable", "agent_error" or
	// "not_managed" (a node of the records this home cannot log in to and
	// cannot reach inside VLESS either: no admin channel inside VLESS
	// here, or its agent is older than M3.6; see ServerInfo.Managed);
	// Error explains it.
	Problem string `json:"problem,omitempty"`
	Error   string `json:"error,omitempty"`
	// Path is how the server was read: "vless" (the admin API inside
	// VLESS) or "ssh"; "" if it was not.
	Path string `json:"path,omitempty"`
	// Managed: this home can log in to the server over SSH (as in
	// ServerInfo): upgrading its agent and uninstalling kvn need that.
	Managed bool `json:"managed"`
	// Outdated: the agent is older than this kvn (its version, or it
	// lacks a feature this kvn's agents have), docs/M3.md 7.5. Unknown
	// (no health): false.
	Outdated bool `json:"outdated,omitempty"`
	// Health is read from the server, or, if it could not be (Problem
	// set), taken from its latest report held by a reachable neighbour
	// (Health.Via says which, docs/M3.md 7.4); nil if there is none.
	Health *agentapi.Health `json:"health,omitempty"`
}

// ServerStatus connects to each known server (or only the one named) and
// reads its health: the home's servers, inside VLESS or over SSH, and the
// nodes of the records the home cannot log in to, inside VLESS
// (docs/M3.md, 7.7). Unreachable servers are reported, not returned as
// errors; their health comes from the latest node report a reachable
// server holds, if any.
func (a *Admin) ServerStatus(ctx context.Context, name string) ([]ServerStatus, error) {
	rep0, _ := a.Home.Replica()
	list, err := a.serverList(rep0)
	if err != nil {
		return nil, err
	}
	ch := a.channel()
	var targets []admin.Server
	for _, srv := range list {
		if name == "" || srv.Name == name {
			targets = append(targets, srv)
		}
	}
	// Nodes of the records this home cannot log in to.
	var view *model.View
	if rep, err := a.Home.Replica(); err == nil {
		view, _ = model.NewView(rep)
		for _, id := range unmanagedNodes(view, list) {
			n := view.Nodes[id]
			srv := admin.Server{Name: n.Name, NodeID: id}
			list = append(list, srv)
			if name == "" || n.Name == name || id == name {
				targets = append(targets, srv)
			}
		}
	}
	var reach []admin.Server // those to connect to
	for _, srv := range targets {
		if srv.Host != "" || ch != nil {
			reach = append(reach, srv)
		}
	}
	got, errs := a.connectAll(ctx, reach, ch)
	sess := map[string]*Session{}
	fail := map[string]error{}
	for i, srv := range reach {
		sess[srv.NodeID], fail[srv.NodeID] = got[i], errs[i]
	}
	out := []ServerStatus{}
	var sessions []*Session // servers that answered, for their reports
	defer func() {
		for _, s := range sessions {
			s.Close()
		}
	}()
	blind := false
	for _, srv := range targets {
		st := ServerStatus{Name: srv.Name, Managed: srv.Host != ""}
		s, err := sess[srv.NodeID], fail[srv.NodeID]
		switch {
		case s == nil && err == nil:
			// Not managed here and no admin channel inside VLESS.
			st.Problem, st.Error = "not_managed", "this device cannot log in to it (not recovered or added here)"
			blind = true
		case err != nil:
			st.Problem, st.Error = "unreachable", err.Error()
			blind = true
		default:
			st.Path = s.Path
			h, err := s.API.Health(ctx)
			if err != nil {
				st.Problem, st.Error = "agent_error", err.Error()
				blind = true
				s.Close()
			} else {
				st.Health = h
				sessions = append(sessions, s)
			}
		}
		out = append(out, st)
	}
	defer func() {
		for i := range out {
			out[i].Outdated = outdated(out[i].Health)
		}
	}()
	if !blind {
		return out, nil
	}
	if name != "" {
		// One server asked for and not reached: ask the others.
		var others []admin.Server
		for _, srv := range list {
			if srv.Name == name || srv.NodeID == name || srv.Host == "" && ch == nil {
				continue
			}
			others = append(others, srv)
		}
		got, _ := a.connectAll(ctx, others, ch)
		for _, s := range got {
			if s != nil {
				sessions = append(sessions, s)
			}
		}
	}
	a.healthFromReports(ctx, list, out, sessions)
	// A node this home cannot log in to whose agent has no admin API inside
	// VLESS (by its report) is not unreachable: it is not managed from
	// here until its agent is upgraded.
	for i, st := range out {
		if !st.Managed && st.Problem == "unreachable" && st.Health != nil && !st.Health.Info.Has(agentapi.FeatureAdminVLESS) {
			out[i].Problem = "not_managed"
			out[i].Error = "this device cannot log in to it, and its agent has no admin API inside VLESS (older than this kvn)"
		}
	}
	return out, nil
}

// healthFromReports fills in the health of the servers in out that could
// not be read, from the latest verified report about each that one of the
// sessions holds. Reports are checked here with the node keys of the local
// records: the neighbour passing a report on is not trusted with it.
func (a *Admin) healthFromReports(ctx context.Context, list []admin.Server, out []ServerStatus, sessions []*Session) {
	rep, err := a.Home.Replica()
	if err != nil {
		return
	}
	view, _ := model.NewView(rep)
	best := latestReports(ctx, view, sessions)
	nodeOf := map[string]string{}
	for _, srv := range list {
		nodeOf[srv.Name] = srv.NodeID
	}
	now := time.Now()
	for i := range out {
		if out[i].Health != nil {
			continue
		}
		b, ok := best[nodeOf[out[i].Name]]
		if !ok {
			continue
		}
		var p agentapi.ReportPayload
		if json.Unmarshal(b.r.Payload, &p) != nil {
			continue
		}
		viaName := b.via.Server.Name
		if n := view.Nodes[b.via.Server.NodeID]; n != nil {
			viaName = n.Name
		}
		h := p.Health
		out[i].Health = &agentapi.Health{
			Time: p.Time, CPUPercent: h.CPUPercent, MemTotal: h.MemTotal, MemUsed: h.MemUsed,
			DiskTotal: h.DiskTotal, DiskUsed: h.DiskUsed, UptimeSec: h.UptimeSec, Load1: h.Load1,
			XrayRunning: h.XrayRunning, XrayUsers: h.XrayUsers, LastPoll: h.LastPoll, LastError: h.LastError,
			Peers: p.Peers,
			Via: &agentapi.Via{NodeID: b.via.Server.NodeID, Name: viaName, ReportTime: p.Time,
				AgeSec: max(0, int64(now.Sub(p.Time)/time.Second))},
			Info: agentapi.Info{NodeID: b.r.NodeID, ClusterID: rep.ClusterID(), AgentVersion: p.AgentVersion,
				XrayVersion: p.XrayVersion, Features: p.Features},
		}
	}
}

// heldReport is a verified node report and the session it was read from.
type heldReport struct {
	r   state.NodeReport
	via *Session
}

// latestReports reads the node reports the sessions hold and returns, per
// node, the verified one with the greatest seq. Reports are checked here
// with the node keys of view (the admin's own records): the neighbour
// passing a report on is not trusted with it. A server's report of itself
// is skipped (it answered directly).
func latestReports(ctx context.Context, view *model.View, sessions []*Session) map[string]heldReport {
	best := map[string]heldReport{}
	for _, s := range sessions {
		resp, err := s.API.Reports(ctx)
		if err != nil {
			continue // an agent before M3.2
		}
		for _, r := range resp.Reports {
			n := view.Nodes[r.NodeID]
			if n == nil || r.NodeID == s.Server.NodeID || state.CheckReport(r, n.NodeKey) != nil {
				continue
			}
			if b, ok := best[r.NodeID]; !ok || r.Seq > b.r.Seq {
				best[r.NodeID] = heldReport{r, s}
			}
		}
	}
	return best
}

func (a *Admin) findServer(name string) (admin.Server, error) {
	rep, _ := a.Home.Replica()
	list, err := a.serverList(rep)
	if err != nil {
		return admin.Server{}, err
	}
	for _, s := range list {
		if s.Name == name {
			return s, nil
		}
	}
	return admin.Server{}, errorf(CodeNotFound, "no server %q", name)
}

// XrayAsset is a node xray archive that is available.
type XrayAsset struct {
	Arch string `json:"arch"`
	Name string `json:"name"`
}

// PrepareXray makes the pinned xray archives for the given node
// architectures available (from the override directory, the cache, or a
// download into the cache), reporting download progress, so that a later
// server add needs no download.
func (a *Admin) PrepareXray(ctx context.Context, arches []string) ([]XrayAsset, error) {
	rep := reporter(ctx)
	src := *a.xray()
	src.Bytes = rep.Download
	out := []XrayAsset{}
	for _, arch := range arches {
		asset, ok := version.XrayAssets[arch]
		if !ok {
			return nil, errorf(CodeBadRequest, "no pinned xray build for linux/%s", arch)
		}
		if _, err := src.NodeBinary(ctx, arch, rep.Log); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &Error{Code: CodeXrayUnavailable, Err: err}
		}
		out = append(out, XrayAsset{Arch: arch, Name: asset.Name})
	}
	return out, nil
}
