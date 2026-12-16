// Package adminops is the admin side of kvn as a library: create a cluster,
// provision servers, manage clients, devices and admin keys, read usage.
// The CLI (cmd/kvn) is a thin shell over it (argument parsing and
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
	// Run runs a shell command on the server as root (nil: not possible
	// over this connection).
	Run func(ctx context.Context, cmd string) error
	// CloseFunc releases the connection (may be nil).
	CloseFunc func()
}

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
	// Connect opens an agent API session to a known server; nil: SSH as
	// root with the cluster key and the pinned host key. Tests replace it.
	Connect func(ctx context.Context, srv admin.Server) (*Session, error)
	// Provision runs the provisioner; nil: provision.Run. Tests replace it.
	Provision func(ctx context.Context, cfg provision.Config) (*provision.Result, error)
	// Upgrade upgrades an installed node; nil: provision.Upgrade. Tests
	// replace it.
	Upgrade func(ctx context.Context, cfg provision.Config) (*provision.Result, error)
	// UpgradeSyncTimeout bounds the wait for a server's neighbours after
	// its upgrade; 0: DefaultUpgradeSyncTimeout.
	UpgradeSyncTimeout time.Duration

	mu sync.Mutex // serializes access to the home's local state
	// recovering is set while Recover runs (guarded by mu).
	recovering bool
}

// New returns an Admin for home with the defaults.
func New(home *admin.Home) *Admin { return &Admin{Home: home} }

func (a *Admin) xray() *xraydist.Source {
	if a.Xray != nil {
		return a.Xray
	}
	return xraydist.ForHome(a.Home.Dir)
}

func (a *Admin) connect(ctx context.Context, srv admin.Server) (*Session, error) {
	if a.Connect != nil {
		return a.Connect(ctx, srv)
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
		Run:       func(ctx context.Context, cmd string) error { _, err := c.Run(ctx, cmd, nil); return err },
		CloseFunc: func() { c.Close() },
	}, nil
}

// cluster is the admin's working state for one operation.
type cluster struct {
	a        *Admin
	ctx      context.Context
	priv     ed25519.PrivateKey
	rep      *state.Replica
	servers  []admin.Server
	sessions []*Session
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
	servers, err := a.Home.Servers()
	if err != nil {
		return nil, err
	}
	c := &cluster{a: a, ctx: ctx, priv: priv, rep: rep, servers: servers}
	if !online {
		return c, nil
	}
	for _, srv := range servers {
		s, err := a.connect(ctx, srv)
		if err != nil {
			c.logf("warning: %v", err)
			continue
		}
		if err := c.sync(ctx, s); err != nil {
			c.logf("warning: %s: sync: %v", srv.Name, err)
			s.Close()
			continue
		}
		c.sessions = append(c.sessions, s)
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
	_, errs := c.rep.ApplyAll(resp.Missing)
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
	if err := c.a.Home.SaveReplica(c.rep); err != nil {
		return err
	}
	if len(c.servers) == 0 {
		c.logf("no servers yet; saved locally, will be sent on \"server add\"")
		return nil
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
	c.logf("delivered to %d of %d servers", delivered, len(c.servers))
	if delivered > 0 {
		// The servers exchange records with each other (docs/M3.md, 3.6).
		for _, srv := range c.servers {
			if !reached[srv.Name] {
				c.logf("  %s: not reached; it gets the change from the other servers", srv.Name)
			}
		}
	}
	if len(rejected) > 0 {
		return errorf(CodeRejected, "rejected: %s", strings.Join(rejected, "; "))
	}
	if delivered == 0 {
		return errorf(CodeNotDelivered, "no server received the change; it is saved locally and will be sent on the next command")
	}
	return nil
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
