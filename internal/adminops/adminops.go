// Package adminops is the admin side of kvn as a library: create a cluster,
// provision servers, manage clients, devices and admin keys, read usage.
// The CLI (internal/cli) is a thin shell over it (argument parsing and
// printing), and the app core (kvn/core/kvncore) exposes it through its
// JSON call interface.
//
// Operations take a context: cancelling it aborts network work. Progress
// and warnings go to the Reporter attached to the context (WithReporter);
// results come back as values with JSON tags (the app's response format).
// Errors carry a stable code where the cause is known (see Error); their
// messages are the CLI's.
//
// An Admin is safe for concurrent use. Operations that read or change the
// home's local state are serialized; the long ones (ServerAdd, Recover)
// take the lock only around their local state changes, so other
// operations run while they wait on the network.
package adminops

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
	"kvn/internal/xraydist"
)

// Error codes (stable, machine-readable; see docs/CORE-API.md).
const (
	CodeBadRequest         = "bad_request"
	CodeNotInitialized     = "not_initialized"
	CodeAlreadyInitialized = "already_initialized"
	CodeBusy               = "busy"
	CodeNotFound           = "not_found"
	CodeAmbiguous          = "ambiguous"
	CodeClientRevoked      = "client_revoked"
	CodeDeviceLimit        = "device_limit"
	CodeNoServers          = "no_servers"
	CodeServerUnreachable  = "server_unreachable"
	CodeNotDelivered       = "not_delivered"
	CodeRejected           = "rejected"
	CodeDeviceEnrolled     = "device_enrolled"
	CodeNotRoot            = "not_root"
	CodeAlreadyRevoked     = "already_revoked"
	CodeRootKey            = "root_key_irrevocable"
	CodeForeignCluster     = "foreign_cluster"
	CodeSSHAuth            = "ssh_auth_failed"
	CodeNoSudo             = "no_sudo"
	CodeHostKey            = "host_key_mismatch"
	CodeAgentBinary        = "agent_binary_missing"
	CodeAgentTooOld        = "agent_too_old"
	CodeXrayUnavailable    = "xray_unavailable"
	// The network's routing rules (docs/M5.md, 4): a limit of the record,
	// a list URL that is not allowed.
	CodeLimitExceeded = "limit_exceeded"
	CodeURLRefused    = "url_refused"
	// Second admin devices (docs/ADMINS.md, 7).
	CodePairingInvalid  = "pairing_invalid"
	CodePairingExpired  = "pairing_expired"
	CodePairingUsed     = "pairing_used"
	CodeAlreadyAdmin    = "already_admin"
	CodeWrongCluster    = "wrong_cluster"
	CodeClockSkew       = "clock_skew"
	CodeAdminKeyRefused = "admin_key_refused"
)

// Error is an error with a stable code. Its message is the wrapped error's.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func errorf(code, format string, a ...any) error {
	return &Error{Code: code, Err: fmt.Errorf(format, a...)}
}

// CodeOf returns the code of a known failure, or "" if err has none.
func CodeOf(err error) string {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &e):
		return e.Code
	case errors.Is(err, admin.ErrNotInitialized):
		return CodeNotInitialized
	case errors.Is(err, admin.ErrAlreadyInitialized):
		return CodeAlreadyInitialized
	case errors.Is(err, provision.ErrForeignCluster):
		return CodeForeignCluster
	case errors.Is(err, provision.ErrRootLoginRejected):
		return CodeSSHAuth
	case errors.Is(err, provision.ErrNoSudo):
		return CodeNoSudo
	case errors.Is(err, provision.ErrAgentTooOld):
		return CodeAgentTooOld
	case errors.Is(err, provision.ErrAgentNewer):
		return CodeAgentNewer
	case errors.Is(err, state.ErrRevoked):
		return CodeAlreadyRevoked
	case errors.Is(err, state.ErrNotRoot):
		return CodeNotRoot
	case sshx.IsAuthError(err):
		return CodeSSHAuth
	}
	return ""
}

// Reporter receives what an operation has to say while it runs. Methods
// may be called from several goroutines but never concurrently for one
// operation.
type Reporter interface {
	// Log is a human-readable progress or warning line (the CLI prints it
	// on stderr).
	Log(msg string)
	// Step is a provisioning step event (server add, root recovery).
	Step(ev provision.Event)
	// Download is the progress of an xray archive download, in bytes
	// (total -1: unknown).
	Download(asset string, done, total int64)
}

type reporterKey struct{}

// WithReporter attaches r to ctx for the operations called with it.
func WithReporter(ctx context.Context, r Reporter) context.Context {
	return context.WithValue(ctx, reporterKey{}, r)
}

type nopReporter struct{}

func (nopReporter) Log(string)                    {}
func (nopReporter) Step(provision.Event)          {}
func (nopReporter) Download(string, int64, int64) {}

func reporter(ctx context.Context) Reporter {
	if r, ok := ctx.Value(reporterKey{}).(Reporter); ok && r != nil {
		return r
	}
	return nopReporter{}
}

func logf(ctx context.Context, format string, a ...any) { reporter(ctx).Log(fmt.Sprintf(format, a...)) }

// Session is an agent API connection to a server.
type Session struct {
	Server admin.Server
	API    *agentapi.Client
	// Run runs a shell command on the server as root and returns its
	// output (nil: not possible over this connection).
	Run func(ctx context.Context, cmd string) (string, error)
	// CloseFunc releases the connection (may be nil).
	CloseFunc func()
	// Path is how the session reaches the agent: PathVLESS or PathSSH
	// ("" for a session a test made).
	Path string
	// VLESSError is why the admin channel inside VLESS was not used for a
	// session over SSH ("" if it was not tried).
	VLESSError string
}

// Paths of a session (docs/M3.md, 7.7).
const (
	// PathVLESS: the admin API inside VLESS, every request signed with the
	// admin key.
	PathVLESS = "vless"
	// PathSSH: the loopback admin API through an SSH port forward as root.
	PathSSH = "ssh"
)

// VLESSEndpoint is how to reach a node's admin API inside VLESS: the
// node's public VLESS + Reality parameters from its admin-signed node
// record and the peer user's credential from the current peering record.
type VLESSEndpoint struct {
	NodeID      string
	Address     string
	Port        int
	SNI         string
	PublicKey   string
	ShortID     string
	Fingerprint string
	UUID        string
}

// Tunnel opens a VLESS + Reality tunnel to a node; dial opens a TCP
// connection to addr (host:port, a name is resolved by the node) through
// it, stop closes it. The app core and the CLI use the embedded xray
// engine (kvn/core); the package itself does not link xray.
type Tunnel func(ctx context.Context, ep VLESSEndpoint) (dial func(ctx context.Context, network, addr string) (net.Conn, error), stop func(), err error)

func (s *Session) Close() {
	if s.CloseFunc != nil {
		s.CloseFunc()
	}
}

// Admin performs admin operations on one home.
type Admin struct {
	Home *admin.Home
	// AgentBinary returns the kvn-agent binary for linux/goarch (amd64,
	// arm64); needed by ServerAdd.
	AgentBinary func(goarch string) ([]byte, error)
	// Xray supplies the node's xray-core archive (ServerAdd); nil: the
	// home's cache with KVN_XRAY_CACHE (xraydist.ForHome).
	Xray *xraydist.Source
	// Connect opens an agent API session to a known server, replacing the
	// choice of path below. Tests replace it.
	Connect func(ctx context.Context, srv admin.Server) (*Session, error)
	// Tunnel opens the admin channel inside VLESS (docs/M3.md, 7.7): with
	// it, sessions go inside VLESS first and over SSH when that fails, and
	// the nodes of the records this home cannot log in to are reached too;
	// nil: SSH only.
	Tunnel Tunnel
	// SSHConnect opens a session over SSH; nil: SSH as root with the
	// cluster key and the pinned host key. Tests replace it.
	SSHConnect func(ctx context.Context, srv admin.Server) (*Session, error)
	// VLESSTimeout bounds opening a session inside VLESS (the tunnel and
	// the first call); 0: DefaultVLESSTimeout.
	VLESSTimeout time.Duration
	// Provision runs the provisioner; nil: provision.Run. Tests replace it.
	Provision func(ctx context.Context, cfg provision.Config) (*provision.Result, error)
	// Login logs in to a server as root for a root recovery or a takeover
	// (and authorizes the new cluster key); nil: provision.Login. Tests
	// replace it.
	Login func(ctx context.Context, cfg provision.Config) (Conn, error)
	// Upgrade upgrades an installed node; nil: provision.Upgrade. Tests
	// replace it.
	Upgrade func(ctx context.Context, cfg provision.Config) (*provision.Result, error)
	// UpgradeSyncTimeout bounds the wait for a server's neighbours after
	// its upgrade; 0: DefaultUpgradeSyncTimeout.
	UpgradeSyncTimeout time.Duration
	// Platform is what this device is (adminlink.Platform*: android,
	// macos, cli), named in its admin requests and admin_info record.
	Platform string
	// JoinPollInterval is how often a pending join asks the nodes whether
	// the grant has arrived; 0: DefaultJoinPollInterval.
	JoinPollInterval time.Duration

	mu sync.Mutex // serializes access to the home's local state
	// recovering is set while Recover runs, joining while AdminJoinWait
	// runs (guarded by mu).
	recovering bool
	joining    bool
}

// New returns an Admin for home with the defaults.
func New(home *admin.Home) *Admin { return &Admin{Home: home} }

func (a *Admin) xray() *xraydist.Source {
	if a.Xray != nil {
		return a.Xray
	}
	return xraydist.ForHome(a.Home.Dir)
}

// DefaultVLESSTimeout bounds opening a session inside VLESS.
const DefaultVLESSTimeout = 10 * time.Second

// channel is what a session inside VLESS needs from the home: the admin
// key, the cluster and the records (node parameters, peer credential).
type channel struct {
	priv      ed25519.PrivateKey
	clusterID string
	view      *model.View
}

// channel loads the home's admin key and records; nil if the admin channel
// inside VLESS cannot be used (no tunnel, a test's Connect, no home).
func (a *Admin) channel() *channel {
	if !a.vlessPossible() {
		return nil
	}
	priv, err := a.Home.AdminKey()
	if err != nil {
		return nil
	}
	rep, err := a.Home.Replica()
	if err != nil {
		return nil
	}
	v, _ := model.NewView(rep)
	return &channel{priv: priv, clusterID: rep.ClusterID(), view: v}
}

// vlessPossible: sessions can go inside VLESS.
func (a *Admin) vlessPossible() bool { return a.Tunnel != nil && a.Connect == nil }

// endpoint returns the VLESS endpoint of node, if the records allow one: a
// live node record with VLESS settings and a peering record.
func (ch *channel) endpoint(node string) (VLESSEndpoint, error) {
	n := ch.view.Nodes[node]
	switch {
	case n == nil:
		return VLESSEndpoint{}, errors.New("no node record")
	case n.VLESS == nil || len(n.VLESS.ShortIDs) == 0:
		return VLESSEndpoint{}, errors.New("no VLESS settings")
	case ch.view.Peering == nil:
		return VLESSEndpoint{}, errors.New("the cluster has no peering record yet")
	}
	fp := n.VLESS.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	return VLESSEndpoint{NodeID: node, Address: n.Address, Port: n.VLESS.Port, SNI: n.VLESS.SNI,
		PublicKey: n.VLESS.PublicKey, ShortID: n.VLESS.ShortIDs[0], Fingerprint: fp, UUID: ch.view.Peering.VLESSUUID}, nil
}

// connect opens an agent API session to srv (docs/M3.md, 7.7): inside
// VLESS first, then over SSH if that fails and the home can log in to the
// server (srv.Host set). A server the home cannot log in to is reachable
// only inside VLESS.
func (a *Admin) connect(ctx context.Context, srv admin.Server) (*Session, error) {
	return a.connectWith(ctx, srv, a.channel())
}

func (a *Admin) connectWith(ctx context.Context, srv admin.Server, ch *channel) (*Session, error) {
	if a.Connect != nil {
		return a.Connect(ctx, srv)
	}
	var vErr error
	if ch != nil && a.Tunnel != nil {
		if s, err := a.connectVLESS(ctx, srv, ch); err == nil {
			return s, nil
		} else {
			vErr = err
		}
	}
	if srv.Host == "" {
		if vErr == nil {
			vErr = errors.New("not possible from here")
		}
		return nil, fmt.Errorf("%s: inside VLESS: %w (and this home cannot log in to it over SSH)", srv.Name, vErr)
	}
	s, err := a.connectSSH(ctx, srv)
	if err != nil {
		if vErr != nil {
			// Both wrapped: a node that refused this home's key inside
			// VLESS still counts as refusing it (admin_key_refused) when
			// the SSH login after it fails too (a revoked co-owner).
			return nil, fmt.Errorf("%w (inside VLESS: %w)", err, vErr)
		}
		return nil, err
	}
	if vErr != nil {
		s.VLESSError = vErr.Error()
	}
	return s, nil
}

// connectVLESS opens a session inside VLESS: a tunnel to the node as the
// peer user, every request signed with the admin key for this node. The
// first call (info) checks that the node serves the admin API there and is
// the node asked for (Reality has authenticated it by its public key).
func (a *Admin) connectVLESS(ctx context.Context, srv admin.Server, ch *channel) (*Session, error) {
	ep, err := ch.endpoint(srv.NodeID)
	if err != nil {
		return nil, err
	}
	timeout := a.VLESSTimeout
	if timeout == 0 {
		timeout = DefaultVLESSTimeout
	}
	octx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial, stop, err := a.Tunnel(octx, ep)
	if err != nil {
		return nil, err
	}
	api := agentapi.NewClient(agentapi.AdminServiceHost, func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Always the service name through the tunnel, never a local
		// resolution.
		return dial(ctx, network, agentapi.AdminServiceAddr)
	})
	me := string(state.KeyIDOf(ch.priv.Public().(ed25519.PublicKey)))
	api.Sign = agentapi.AdminSigner(ch.priv, ch.clusterID, me, srv.NodeID, time.Now)
	info, err := api.Info(octx)
	if err != nil {
		stop()
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the request is always the same: say only what went wrong
		}
		return nil, err
	}
	if info.NodeID != srv.NodeID {
		stop()
		return nil, fmt.Errorf("answered as node %s", info.NodeID)
	}
	return &Session{Server: srv, API: api, Path: PathVLESS, CloseFunc: func() { api.HTTP.CloseIdleConnections(); stop() }}, nil
}

// keyRefused reports whether a session failed because the node refused the
// admin key inside VLESS (unauthorized: not a current admin key, or the
// clocks are off; wrong_cluster).
func keyRefused(err error) bool {
	var ae *agentapi.APIError
	return errors.As(err, &ae) && (ae.Code == agentapi.CodeUnauthorized || ae.Code == agentapi.CodeWrongCluster)
}

// connectSSH opens a session over SSH as root with the cluster key and the
// pinned host key.
func (a *Admin) connectSSH(ctx context.Context, srv admin.Server) (*Session, error) {
	if a.SSHConnect != nil {
		s, err := a.SSHConnect(ctx, srv)
		if s != nil {
			s.Path = PathSSH
		}
		return s, err
	}
	signer, _, err := a.Home.ClusterSSH()
	if err != nil {
		return nil, err
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(srv.HostKey))
	if err != nil {
		return nil, fmt.Errorf("%s: bad pinned host key: %w", srv.Name, err)
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := sshx.Dial(dctx, sshx.Target{Host: srv.Host, Port: srv.SSHPort, User: "root"},
		[]ssh.AuthMethod{ssh.PublicKeys(signer)}, ssh.FixedHostKey(hk))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", srv.Name, err)
	}
	return &Session{
		Server:    srv,
		API:       agentapi.NewClient("", c.DialContext),
		Run:       func(ctx context.Context, cmd string) (string, error) { return c.Run(ctx, cmd, nil) },
		CloseFunc: func() { c.Close() },
		Path:      PathSSH,
	}, nil
}

// connectAll opens sessions to the servers at once (each may take up to
// the VLESS and SSH timeouts), in their order.
func (a *Admin) connectAll(ctx context.Context, servers []admin.Server, ch *channel) ([]*Session, []error) {
	sessions, errs := make([]*Session, len(servers)), make([]error, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sessions[i], errs[i] = a.connectWith(ctx, srv, ch)
		}()
	}
	wg.Wait()
	return sessions, errs
}

// cluster is the admin's working state for one operation.
type cluster struct {
	a    *Admin
	ctx  context.Context
	priv ed25519.PrivateKey
	rep  *state.Replica
	// servers are the home's servers (it can log in to them: servers.json
	// and, with an SSH key, the server_ssh records); remote the
	// live nodes of the records it cannot log in to but reaches inside
	// VLESS (empty without a Tunnel), docs/M3.md 7.7.
	servers  []admin.Server
	remote   []admin.Server
	sessions []*Session
}

// all returns the servers an operation addresses: the home's, then the
// remote ones.
func (c *cluster) all() []admin.Server {
	return append(append([]admin.Server(nil), c.servers...), c.remote...)
}

// open loads the local state and, if online, connects to every server and
// syncs records both ways. The caller holds a.mu.
func (a *Admin) open(ctx context.Context, online bool) (*cluster, error) {
	priv, err := a.Home.AdminKey()
	if err != nil {
		return nil, err
	}
	rep, err := a.Home.Replica()
	if err != nil {
		return nil, err
	}
	servers, err := a.serverList(rep)
	if err != nil {
		return nil, err
	}
	c := &cluster{a: a, ctx: ctx, priv: priv, rep: rep, servers: servers}
	if !online {
		return c, nil
	}
	var ch *channel
	if a.vlessPossible() {
		view, _ := model.NewView(rep)
		ch = &channel{priv: priv, clusterID: rep.ClusterID(), view: view}
		for _, id := range unmanagedNodes(view, servers) {
			if n := view.Nodes[id]; n.VLESS != nil {
				c.remote = append(c.remote, admin.Server{Name: n.Name, NodeID: id})
			}
		}
	}
	targets := c.all()
	sessions, errs := a.connectAll(ctx, targets, ch)
	var retry []admin.Server
	refused := 0
	for i, srv := range targets {
		if errs[i] != nil {
			c.logf("warning: %v", errs[i])
			retry = append(retry, srv)
			if keyRefused(errs[i]) {
				refused++
			}
			continue
		}
		if err := c.sync(ctx, sessions[i]); err != nil {
			c.logf("warning: %s: sync: %v", srv.Name, err)
			sessions[i].Close()
			continue
		}
		c.sessions = append(c.sessions, sessions[i])
	}
	// The sync may have brought a new peer credential (another admin
	// removed a node as compromised, docs/M3.md 7.3): the servers not
	// reached inside VLESS with the old one get another try.
	if ch != nil && len(retry) > 0 && len(c.sessions) > 0 {
		view, _ := model.NewView(rep)
		if view.Peering != nil && (ch.view.Peering == nil || ch.view.Peering.VLESSUUID != view.Peering.VLESSUUID) {
			c.logf("the peer credential changed; trying again inside VLESS")
			ch = &channel{priv: priv, clusterID: rep.ClusterID(), view: view}
			sessions, errs := a.connectAll(ctx, retry, ch)
			for i, srv := range retry {
				if errs[i] != nil {
					c.logf("warning: %v", errs[i])
					continue
				}
				if err := c.sync(ctx, sessions[i]); err != nil {
					c.logf("warning: %s: sync: %v", srv.Name, err)
					sessions[i].Close()
					continue
				}
				c.sessions = append(c.sessions, sessions[i])
			}
		}
	}
	// The sync may have brought servers this home did not know: another
	// admin installed one (its node and server_ssh records). They are
	// reached now as well, not only from the next command on: delivery
	// counts them, and an operation may name them.
	if len(c.sessions) > 0 {
		refused += c.connectLearned(ctx, ch != nil)
	}
	c.logPaths()
	if len(c.sessions) == 0 && refused > 0 {
		// Every node that answered inside VLESS refused this home's key
		// (docs/ADMINS.md, 7): say so, not "servers unreachable".
		return nil, errorf(CodeAdminKeyRefused, "the servers do not accept the admin key of this home (%d refused it): it was revoked, the network moved to another root key, or this device's clock is wrong", refused)
	}
	if len(c.sessions) > 0 {
		c.ensurePeering(ctx)
	}
	if err := a.Home.SaveReplica(rep); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// connectLearned adds to c the servers and remote nodes of the records
// that were not there when open listed them (the sync brought them),
// connects to them and syncs; vless tells whether the admin channel
// inside VLESS is used. It returns how many of them refused this home's
// key. The caller holds a.mu.
func (c *cluster) connectLearned(ctx context.Context, vless bool) (refused int) {
	known := map[string]bool{}
	for _, s := range c.all() {
		known[s.NodeID] = true
	}
	servers, err := c.a.serverList(c.rep)
	if err != nil {
		c.logf("warning: %v", err)
		return 0
	}
	var learned []admin.Server
	for _, s := range servers {
		if !known[s.NodeID] {
			known[s.NodeID] = true
			c.servers = append(c.servers, s)
			learned = append(learned, s)
		}
	}
	view, _ := model.NewView(c.rep)
	var ch *channel
	if vless {
		ch = &channel{priv: c.priv, clusterID: c.rep.ClusterID(), view: view}
		for _, id := range unmanagedNodes(view, c.servers) {
			if n := view.Nodes[id]; !known[id] && n.VLESS != nil {
				known[id] = true
				s := admin.Server{Name: n.Name, NodeID: id}
				c.remote = append(c.remote, s)
				learned = append(learned, s)
			}
		}
	}
	if len(learned) == 0 {
		return 0
	}
	sessions, errs := c.a.connectAll(ctx, learned, ch)
	for i, srv := range learned {
		if errs[i] != nil {
			c.logf("warning: %v", errs[i])
			if keyRefused(errs[i]) {
				refused++
			}
			continue
		}
		if err := c.sync(ctx, sessions[i]); err != nil {
			c.logf("warning: %s: sync: %v", srv.Name, err)
			sessions[i].Close()
			continue
		}
		c.sessions = append(c.sessions, sessions[i])
	}
	return refused
}

// ensurePeering creates the peering record (the node-to-node credential,
// docs/M3.md 3.2) after the sync if the cluster has none, and delivers it
// to the connected servers. Failures are warnings: the record is saved
// locally and the next command's sync delivers it.
func (c *cluster) ensurePeering(ctx context.Context) {
	recs, err := c.newPeering()
	if err != nil {
		c.logf("warning: peering credentials: %v", err)
		return
	}
	for _, rec := range recs {
		for _, s := range c.sessions {
			resp, err := s.API.Apply(ctx, agentapi.ApplyRequest{Records: []state.Record{rec}})
			if err != nil {
				c.logf("warning: %s: %v", s.Server.Name, err)
				continue
			}
			for _, r := range resp.Rejected {
				c.logf("warning: %s rejected %s/%s: %s", s.Server.Name, r.Kind, r.ID, r.Error)
			}
		}
	}
}

// newPeering signs and applies locally a peering record if the replica has
// none (live or not decodable by this version: a record stored at all
// counts), or returns nothing.
func (c *cluster) newPeering() ([]state.Record, error) {
	if rec, ok := c.rep.Get(model.KindPeering, c.rep.ClusterID()); ok && !rec.Deleted {
		return nil, nil
	}
	rec, err := c.sign(model.KindPeering, c.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false)
	if err != nil {
		return nil, err
	}
	return []state.Record{rec}, nil
}

func (c *cluster) logf(format string, a ...any) { logf(c.ctx, format, a...) }

// logPaths says in the operation log how each connected server was
// reached (docs/M3.md, 7.7): "connected: vps1 inside VLESS, vps3 over SSH
// (inside VLESS: ...)". Sessions a test made have no path: no line.
func (c *cluster) logPaths() {
	var parts []string
	for _, s := range c.sessions {
		switch s.Path {
		case PathVLESS:
			parts = append(parts, s.Server.Name+" inside VLESS")
		case PathSSH:
			p := s.Server.Name + " over SSH"
			if s.VLESSError != "" {
				p += " (inside VLESS: " + s.VLESSError + ")"
			}
			parts = append(parts, p)
		}
	}
	if len(parts) > 0 {
		c.logf("connected: %s", strings.Join(parts, ", "))
	}
}

func (c *cluster) Close() {
	for _, s := range c.sessions {
		s.Close()
	}
}

// sync pulls records the local copy lacks and pushes those the node lacks.
func (c *cluster) sync(ctx context.Context, s *Session) error {
	resp, err := s.API.Sync(ctx, agentapi.SyncRequest{Digest: c.rep.Digest()})
	if err != nil {
		return err
	}
	recent := c.recentlyMine(resp.Missing)
	_, errs := c.rep.ApplyAll(resp.Missing)
	c.noteOverwrites(recent)
	for _, err := range errs {
		// A record of a key this copy knows is revoked is expected from
		// a node that has not got the revocation yet; the push below
		// delivers it.
		if !errors.Is(err, state.ErrRevoked) {
			c.logf("warning: %s: record not accepted: %v", s.Server.Name, err)
		}
	}
	push := c.rep.Missing(resp.Digest)
	if len(push) == 0 {
		return nil
	}
	ar, err := s.API.Apply(ctx, agentapi.ApplyRequest{Records: push})
	if err != nil {
		return err
	}
	for _, r := range ar.Rejected {
		c.logf("warning: %s rejected %s/%s: %s", s.Server.Name, r.Kind, r.ID, r.Error)
	}
	return nil
}

// view decodes the local records.
func (c *cluster) view() *model.View {
	v, errs := model.NewView(c.rep)
	for _, err := range errs {
		c.logf("warning: %v", err)
	}
	return v
}

// sign creates and locally applies a record.
func (c *cluster) sign(kind, id string, payload any, deleted bool) (state.Record, error) {
	return admin.Sign(c.rep, c.priv, kind, id, payload, deleted)
}

// commit saves the local copy and delivers records to every connected
// server. It fails if a server rejects a record or no server got them.
func (c *cluster) commit(ctx context.Context, recs ...state.Record) error {
	_, err := c.commitCounted(ctx, recs...)
	return err
}

// Delivery is how many servers got a change (Servers: the servers of the
// cluster the change was for).
type Delivery struct {
	Delivered int `json:"delivered"`
	Servers   int `json:"servers"`
}

// commitCounted is commit that also says how many servers got the records.
func (c *cluster) commitCounted(ctx context.Context, recs ...state.Record) (Delivery, error) {
	if err := c.a.Home.SaveReplica(c.rep); err != nil {
		return Delivery{}, err
	}
	all := c.all()
	if len(all) == 0 {
		c.logf("no servers yet; saved locally, will be sent on \"server add\"")
		return Delivery{}, nil
	}
	delivered := 0
	var rejected []string
	reached := map[string]bool{}
	for _, s := range c.sessions {
		resp, err := s.API.Apply(ctx, agentapi.ApplyRequest{Records: recs})
		if err != nil {
			c.logf("warning: %s: %v", s.Server.Name, err)
			continue
		}
		reached[s.Server.Name] = true
		for _, r := range resp.Rejected {
			rejected = append(rejected, fmt.Sprintf("%s: %s/%s: %s", s.Server.Name, r.Kind, r.ID, r.Error))
		}
		if len(resp.Rejected) == 0 {
			delivered++
		}
	}
	c.logf("delivered to %d of %d servers", delivered, len(all))
	if delivered > 0 {
		// The servers exchange records with each other (docs/M3.md, 3.6).
		for _, srv := range all {
			if !reached[srv.Name] {
				c.logf("  %s: not reached; it gets the change from the other servers", srv.Name)
			}
		}
	}
	d := Delivery{Delivered: delivered, Servers: len(all)}
	if len(rejected) > 0 {
		return d, errorf(CodeRejected, "rejected: %s", strings.Join(rejected, "; "))
	}
	if delivered == 0 {
		return d, errorf(CodeNotDelivered, "no server received the change; it is saved locally and will be sent on the next command")
	}
	return d, nil
}

// findClient resolves a client by ID or unique name.
func findClient(v *model.View, ref string) (string, *model.Client, error) {
	if c, ok := v.Clients[ref]; ok {
		return ref, c, nil
	}
	var id string
	for cid, c := range v.Clients {
		if c.Name == ref {
			if id != "" {
				return "", nil, errorf(CodeAmbiguous, "client name %q is ambiguous; use the ID", ref)
			}
			id = cid
		}
	}
	if id == "" {
		return "", nil, errorf(CodeNotFound, "no client %q", ref)
	}
	return id, v.Clients[id], nil
}

func findDevice(v *model.View, ref string) (string, *model.Device, error) {
	if d, ok := v.Devices[ref]; ok {
		return ref, d, nil
	}
	var id string
	for did, d := range v.Devices {
		if d.Name == ref {
			if id != "" {
				return "", nil, errorf(CodeAmbiguous, "device name %q is ambiguous; use the ID", ref)
			}
			id = did
		}
	}
	if id == "" {
		return "", nil, errorf(CodeNotFound, "no device %q", ref)
	}
	return id, v.Devices[id], nil
}

func sortedKeys[T any](m map[string]T) []string {
	return slices.Sorted(maps.Keys(m))
}
