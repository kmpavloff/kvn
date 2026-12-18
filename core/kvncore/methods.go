package kvncore

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/core/client"
	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/vpnhost"
	"kvn/core/profile"
	"kvn/internal/adminops"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/version"
)

// reporter adapts a call's reporter to adminops.
type reporter struct {
	r    *callapi.Reporter
	emit func(typ string, data any)
}

// tagged returns v's JSON object with the call's tags (the managed
// network) added.
func (x reporter) tagged(v any) any {
	tags := x.r.Tags()
	if len(tags) == 0 {
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return v
	}
	for k, t := range tags {
		if _, taken := m[k]; !taken && t != "" {
			m[k] = t
		}
	}
	return m
}

func (x reporter) Log(msg string)          { x.r.Log(msg) }
func (x reporter) Step(ev provision.Event) { x.r.Progress("step", ev) }
func (x reporter) Download(asset string, done, total int64) {
	x.r.Progress("download", map[string]any{"asset": asset, "done": done, "total": total})
}

// JoinProgress reports how admin.join_wait goes (adminops.JoinReporter).
func (x reporter) JoinProgress(state, node string) {
	x.r.Progress("join", map[string]string{"state": state, "node": node})
}

// Overwritten reports a change of this app another admin's replaced
// (adminops.OverwriteReporter) as the event record.overwritten.
func (x reporter) Overwritten(o adminops.Overwrite) {
	if x.emit != nil {
		x.emit("record.overwritten", x.tagged(o))
	}
}

func (c *Core) withReporter(ctx context.Context, r *callapi.Reporter) context.Context {
	ctx = context.WithValue(ctx, reporterKey{}, r)
	return adminops.WithReporter(ctx, reporter{r: r, emit: c.d.Emit})
}

// method builds a synchronous method from a request type and a function.
func method[Req any](c *Core, fn func(ctx context.Context, req *Req) (any, error)) callapi.Method {
	return callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		return &callapi.Prepared{Run: func(ctx context.Context, r *callapi.Reporter) (any, error) {
			return fn(c.withReporter(ctx, r), req)
		}}, nil
	}}
}

// netTags are the tags of a call bound to managed network id: its ID and,
// once it has one, its cluster ID.
func netTags(id string, a *adminops.Admin) map[string]string {
	t := map[string]string{"network": id}
	switch {
	case a == nil:
	case a.Home.Initialized():
		if cfg, err := a.Home.Config(); err == nil {
			t["cluster_id"] = cfg.ClusterID
		}
	case a.Home.JoinPending():
		if st, err := a.ClusterState(context.Background()); err == nil && st.Join != nil {
			t["cluster_id"] = st.Join.ClusterID
		}
	}
	return t
}

// adminMethod builds a synchronous admin method: it works on the network
// that is active when the call starts.
func adminMethod[Req any](c *Core, fn func(ctx context.Context, a *adminops.Admin, req *Req) (any, error)) callapi.Method {
	return callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		id, a, err := c.nets.active()
		if err != nil {
			return nil, err
		}
		return &callapi.Prepared{Tags: netTags(id, a), Run: func(ctx context.Context, r *callapi.Reporter) (any, error) {
			return fn(c.withReporter(ctx, r), a, req)
		}}, nil
	}}
}

// listMethod builds a synchronous method that changes the list of managed
// networks or the active one: one at a time (networks.listMu). fn names
// the network it worked on in tags.
func listMethod[Req any](c *Core, fn func(ctx context.Context, req *Req, tags map[string]string) (any, error)) callapi.Method {
	return callapi.Method{Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		tags := map[string]string{}
		return &callapi.Prepared{Tags: tags, Run: func(ctx context.Context, r *callapi.Reporter) (any, error) {
			c.nets.listMu.Lock()
			defer c.nets.listMu.Unlock()
			return fn(c.withReporter(ctx, r), req, tags)
		}}, nil
	}}
}

// setTags fills a listMethod's tags.
func setTags(tags map[string]string, id string, a *adminops.Admin) {
	for k, v := range netTags(id, a) {
		tags[k] = v
	}
}

// longMethod builds an operation: validate checks the request and returns
// its exclusivity key.
func longMethod[Req any](c *Core, opID func(*Req) string, validate func(*Req) (string, error), fn func(ctx context.Context, req *Req) (any, error)) callapi.Method {
	return callapi.Method{Long: true, Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		key, err := validate(req)
		if err != nil {
			return nil, err
		}
		return &callapi.Prepared{Key: key, OperationID: opID(req), Run: func(ctx context.Context, r *callapi.Reporter) (any, error) {
			return fn(c.withReporter(ctx, r), req)
		}}, nil
	}}
}

// netOp is an operation bound to a managed network: where it runs and
// what to do when the call is over.
type netOp struct {
	id   string
	a    *adminops.Admin
	key  string
	done func()
}

// adminLongMethod builds an operation bound to a managed network: prepare
// picks the network (usually the active one), checks the request and
// returns the operation's exclusivity key; fn runs on that network to the
// end, whatever becomes active meanwhile. Its events carry the network.
func adminLongMethod[Req any](c *Core, opID func(*Req) string, prepare func(req *Req) (*netOp, error), fn func(ctx context.Context, op *netOp, req *Req) (any, error)) callapi.Method {
	return callapi.Method{Long: true, Prepare: func(raw []byte) (*callapi.Prepared, error) {
		req := new(Req)
		if err := callapi.Decode(raw, req); err != nil {
			return nil, err
		}
		op, err := prepare(req)
		if err != nil {
			return nil, err
		}
		return &callapi.Prepared{Key: op.key, OperationID: opID(req), Tags: netTags(op.id, op.a), Done: op.done,
			Run: func(ctx context.Context, r *callapi.Reporter) (any, error) {
				return fn(c.withReporter(ctx, r), op, req)
			}}, nil
	}}
}

// activeOp is the active network for an operation; bound counts it as an
// operation that stops the list from changing (networks.bound). It takes
// networks.listMu, so that no list change (admin.leave setting the home
// aside, say) runs between choosing the network and counting the
// operation.
func (c *Core) activeOp(bound bool) (*netOp, error) {
	c.nets.listMu.Lock()
	defer c.nets.listMu.Unlock()
	return c.activeOpLocked(bound)
}

// activeOpLocked is activeOp for a caller holding networks.listMu.
func (c *Core) activeOpLocked(bound bool) (*netOp, error) {
	id, a, err := c.nets.active()
	if err != nil {
		return nil, err
	}
	op := &netOp{id: id, a: a}
	if bound {
		c.nets.startBound()
		op.done = c.nets.endBound
	}
	return op, nil
}

// fail releases what prepare took for an operation that does not start.
func (op *netOp) fail(err error) (*netOp, error) {
	if op.done != nil {
		op.done()
	}
	return nil, err
}

func badRequest(format string, a ...any) error {
	return callapi.Errorf(callapi.CodeBadRequest, format, a...)
}

type empty struct{}

// Requests. Field names are the JSON API (docs/CORE-API.md).

type clusterCreateReq struct {
	Name string `json:"name"`
}

// loginReq is how server.add and cluster.recover log in.
type loginReq struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	User string `json:"user,omitempty"`
	// Password for SSH and sudo; used once, never stored or reported.
	Password string `json:"password,omitempty"`
	// IdentityPEM is an OpenSSH/PEM private key for the login.
	IdentityPEM string `json:"identity_pem,omitempty"`
	// IdentityPassphrase opens IdentityPEM if it is encrypted; like the
	// password, used once, never stored or reported.
	IdentityPassphrase string `json:"identity_passphrase,omitempty"`
	// HostKey is the expected host key fingerprint (SHA256:...).
	HostKey string `json:"host_key,omitempty"`

	key ssh.Signer // IdentityPEM, opened by validate
}

func (l *loginReq) validate() error {
	if strings.TrimSpace(l.Host) == "" {
		return badRequest("host is required")
	}
	if l.Port < 0 || l.Port > 65535 {
		return badRequest("port out of range")
	}
	if l.IdentityPassphrase != "" && l.IdentityPEM == "" {
		l.IdentityPassphrase = ""
		return badRequest("identity_passphrase needs identity_pem")
	}
	// Without a password and a key, a re-run after the password was
	// disabled works with the cluster key alone; that is allowed.
	if l.IdentityPEM != "" && l.key == nil {
		k, err := l.signer()
		if err != nil {
			return err
		}
		l.key = k
	}
	return nil
}

// signer opens the key and forgets the passphrase. Errors name the host
// (recovery takes several) but never repeat the key or the passphrase.
func (l *loginReq) signer() (ssh.Signer, error) {
	pass := []byte(l.IdentityPassphrase)
	l.IdentityPassphrase = ""
	k, err := sshx.ParseLoginKey([]byte(l.IdentityPEM), pass)
	clear(pass)
	if err == nil {
		return k, nil
	}
	switch {
	case errors.Is(err, sshx.ErrPassphraseNeeded):
		return nil, callapi.Errorf(CodeIdentityPassphraseNeeded, "the identity_pem key of %s is protected by a passphrase: pass identity_passphrase", l.Host)
	case errors.Is(err, sshx.ErrWrongPassphrase):
		return nil, callapi.Errorf(CodeIdentityPassphraseWrong, "identity_passphrase does not open the identity_pem key of %s", l.Host)
	case errors.Is(err, sshx.ErrKeyUnsupported):
		// The text names the format or cipher, never key material.
		return nil, callapi.Errorf(CodeIdentityUnsupported, "the identity_pem key of %s: %v", l.Host, err)
	}
	// The parser's message is not echoed: it is about secret input.
	return nil, badRequest("identity_pem of %s is not a valid SSH private key", l.Host)
}

// login converts and forgets the secrets of the request.
func (l *loginReq) login() (adminops.LoginRequest, error) {
	out := adminops.LoginRequest{Host: l.Host, Port: l.Port, User: l.User, Password: l.Password, HostKeyFingerprint: l.HostKey}
	if l.IdentityPEM != "" && l.key == nil {
		k, err := l.signer()
		if err != nil {
			return out, err
		}
		l.key = k
	}
	if l.key != nil {
		out.LoginKeys = []ssh.Signer{l.key}
	}
	l.Password, l.IdentityPEM, l.IdentityPassphrase, l.key = "", "", "", nil
	return out, nil
}

type serverAddReq struct {
	callapi.OpField
	loginReq
	Name        string `json:"name,omitempty"`
	Address     string `json:"address,omitempty"`
	VLESSPort   int    `json:"vless_port,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Dest        string `json:"dest,omitempty"`
	SkipUpgrade bool   `json:"skip_upgrade,omitempty"`
}

type recoverReq struct {
	callapi.OpField
	loginReq
	Name string `json:"name,omitempty"`
	// Hosts: more servers to recover with the same new root (or all of
	// them, without host).
	Hosts          []recoverHostReq `json:"hosts,omitempty"`
	KeepOldSSHKeys bool             `json:"keep_old_ssh_keys,omitempty"`
	// Add: recover a network this device does not manage, next to the
	// others, even if the active one could take more servers of its own
	// earlier recovery.
	Add bool `json:"add,omitempty"`
}

type recoverHostReq struct {
	loginReq
	Name string `json:"name,omitempty"`
}

func (r *recoverReq) validate() error {
	if r.Host == "" && len(r.Hosts) == 0 {
		return badRequest("host is required")
	}
	if r.Host != "" {
		if err := r.loginReq.validate(); err != nil {
			return err
		}
	}
	for i := range r.Hosts {
		if err := r.Hosts[i].validate(); err != nil {
			return err
		}
	}
	return nil
}

// request converts and forgets the secrets of the request.
func (r *recoverReq) request() (adminops.RecoverRequest, error) {
	out := adminops.RecoverRequest{Name: r.Name, KeepOldSSHKeys: r.KeepOldSSHKeys}
	var err error
	if r.Host != "" {
		if out.LoginRequest, err = r.login(); err != nil {
			return out, err
		}
	}
	for i := range r.Hosts {
		l, err := r.Hosts[i].login()
		if err != nil {
			return out, err
		}
		out.Hosts = append(out.Hosts, adminops.RecoverHost{LoginRequest: l, Name: r.Hosts[i].Name})
	}
	r.Hosts = nil
	return out, nil
}

type nameReq struct {
	Name string `json:"name"`
}

type serverStatusReq struct {
	Name string `json:"name,omitempty"`
}

type serverRemoveReq struct {
	Name        string `json:"name"`
	Compromised bool   `json:"compromised,omitempty"`
	KeepFiles   bool   `json:"keep_files,omitempty"`
	Force       bool   `json:"force,omitempty"`
	// Uninstall is accepted for compatibility: uninstalling (if
	// reachable) is the default; keep_files skips it.
	Uninstall bool `json:"uninstall,omitempty"`
}

type serverSetReq struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Force  bool   `json:"force,omitempty"`
}

type serverUpgradeReq struct {
	callapi.OpField
	Names []string `json:"names,omitempty"`
	All   bool     `json:"all,omitempty"`
}

type limitsReq struct {
	// QuotaBytes per month (0: unlimited).
	QuotaBytes *uint64 `json:"quota_bytes,omitempty"`
	// ExpiresAt: YYYY-MM-DD (00:00 UTC) or RFC 3339; "" or "none": never.
	ExpiresAt *string `json:"expires_at,omitempty"`
	// MaxDevices (0: unlimited).
	MaxDevices *int `json:"max_devices,omitempty"`
}

func (l *limitsReq) limits() (adminops.Limits, error) {
	out := adminops.Limits{QuotaBytes: l.QuotaBytes, MaxDevices: l.MaxDevices}
	if l.ExpiresAt != nil {
		t, err := adminops.ParseExpiry(*l.ExpiresAt)
		if err != nil {
			return out, err
		}
		out.ExpiresAt, out.ClearExpiry = t, t == nil
	}
	if l.MaxDevices != nil && *l.MaxDevices < 0 {
		return out, badRequest("max_devices must be >= 0")
	}
	return out, nil
}

type clientAddReq struct {
	Name string `json:"name"`
	limitsReq
}

type clientSetReq struct {
	Client string `json:"client"`
	limitsReq
}

type clientReq struct {
	Client string `json:"client"`
}

type deviceAddReq struct {
	Client       string `json:"client"`
	Name         string `json:"name,omitempty"`
	Type         string `json:"type,omitempty"`
	Invite       bool   `json:"invite,omitempty"`
	InviteTTLSec int64  `json:"invite_ttl_sec,omitempty"`
}

type deviceReq struct {
	Device string `json:"device"`
}

type deviceInviteReq struct {
	Device string `json:"device"`
	TTLSec int64  `json:"ttl_sec,omitempty"`
	Reset  bool   `json:"reset,omitempty"`
}

type deviceListReq struct {
	Client string `json:"client,omitempty"`
}

type usageReq struct {
	Period string `json:"period,omitempty"`
}

type adminRevokeReq struct {
	Key     string `json:"key"`
	Discard bool   `json:"discard,omitempty"`
	// Keep: with discard, the records to keep ("kind/id" of
	// admin.revoke_plan); absent: the plan's defaults.
	Keep []string `json:"keep,omitempty"`
}

type adminRevokePlanReq struct {
	Key     string `json:"key"`
	Discard bool   `json:"discard,omitempty"`
}

type takeoverReq struct {
	callapi.OpField
}

// Second admin devices (docs/ADMINS.md, 7).

type adminPairReq struct {
	Name   string `json:"name,omitempty"`
	SSH    bool   `json:"ssh,omitempty"`
	TTLSec int64  `json:"ttl_sec,omitempty"`
}

type pairingReq struct {
	PairingID string `json:"pairing_id"`
}

type adminRequestReq struct {
	Request string `json:"request"`
}

type adminGrantReq struct {
	Request string `json:"request"`
	Name    string `json:"name,omitempty"`
}

type adminRenameReq struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

type adminJoinReq struct {
	Link string `json:"link"`
	Name string `json:"name,omitempty"`
	// SSH: absent, as the invite offers; false: no server login (a
	// helper); true: only if the invite offers it.
	SSH *bool `json:"ssh,omitempty"`
}

type adminJoinWaitReq struct {
	callapi.OpField
	// ID: the managed network whose join to wait for; empty: the active
	// one.
	ID string `json:"id,omitempty"`
}

type networkReq struct {
	// ID: a managed network (cluster.list); empty: the active one.
	ID string `json:"id,omitempty"`
}

type adminLeaveReq struct {
	// Force: also for the device holding the root key.
	Force bool `json:"force,omitempty"`
}

type xrayPrepareReq struct {
	callapi.OpField
	// Arch: node architectures (amd64, arm64); default both.
	Arch []string `json:"arch,omitempty"`
}

type linkReq struct {
	Link string `json:"link"`
}

type acceptReq struct {
	Link string `json:"link"`
	// Replace is accepted for compatibility (apps before issue #17) and
	// ignored: an invite adds an access next to the others.
	Replace bool `json:"replace,omitempty"`
}

type refreshReq struct {
	// Server: ask this profile server first ("vless:<node ID>"): the one
	// a VPN running outside this core (the Apple extension) goes through.
	// Only for the active access.
	Server string `json:"server,omitempty"`
	// ID: the access to refresh; empty: the active one.
	ID string `json:"id,omitempty"`
}

type accessReq struct {
	ID string `json:"id"`
}

// vpnConfigReq: WithoutRouting gives the profile without split
// tunnelling (everything through the VPN): the Apple extension asks so
// until it has a resolver of the local network (docs/M5.md, 10.2, step
// M5.5), since the screen that would let the person override the
// network's rules is not shown there either.
type vpnConfigReq struct {
	WithoutRouting bool `json:"without_routing,omitempty"`
}

func required(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return badRequest("%s is required", field)
	}
	return nil
}

func (c *Core) register() {
	d := c.d
	d.Register("core.version", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"version": version.Version, "xray_core": engine.CoreVersion(), "xray_node": version.Xray,
			"api": callapi.APIVersion, "surface": "full"}, nil
	}))
	d.Register("core.methods", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"methods": d.Methods()}, nil
	}))

	c.registerNetworks()

	// cluster (the active managed network)
	d.Register("cluster.state", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) { return a.ClusterState(ctx) }))
	d.Register("cluster.rename", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *clusterCreateReq) (any, error) {
		res, err := a.ClusterRename(ctx, r.Name)
		if err == nil {
			c.networksChanged()
		}
		return res, err
	}))

	// server
	d.Register("server.add", adminLongMethod(c, func(r *serverAddReq) string { return r.OperationID },
		func(r *serverAddReq) (*netOp, error) {
			if err := r.validate(); err != nil {
				return nil, err
			}
			op, err := c.activeOp(true)
			if err != nil {
				return nil, err
			}
			if !op.a.Home.Initialized() {
				return op.fail(callapi.Errorf(adminops.CodeNotInitialized, "no cluster yet: create one first"))
			}
			if !op.a.Home.HasClusterSSH() {
				return op.fail(callapi.Errorf(adminops.CodeNoSSHKey, "this app was added as an admin without server login: it cannot install servers"))
			}
			op.key = "server.add:" + adminops.ServerAddRequest{LoginRequest: adminops.LoginRequest{Host: r.Host, Port: r.Port}}.Key()
			return op, nil
		},
		func(ctx context.Context, op *netOp, r *serverAddReq) (any, error) {
			login, err := r.login()
			if err != nil {
				return nil, err
			}
			res, err := op.a.ServerAdd(ctx, adminops.ServerAddRequest{LoginRequest: login, Name: r.Name, Address: r.Address,
				VLESSPort: r.VLESSPort, SNI: r.SNI, Dest: r.Dest, SkipUpgrade: r.SkipUpgrade})
			c.networksChanged()
			return res, err
		}))
	d.Register("server.list", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) {
		l, err := a.ServerList(ctx)
		return wrap("servers", l, err)
	}))
	d.Register("server.status", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *serverStatusReq) (any, error) {
		l, err := a.ServerStatus(ctx, r.Name)
		return wrap("servers", l, err)
	}))
	d.Register("server.remove", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *serverRemoveReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		return a.ServerRemove(ctx, adminops.ServerRemoveRequest{Name: r.Name, Compromised: r.Compromised, KeepFiles: r.KeepFiles, Force: r.Force})
	}))
	d.Register("server.set", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *serverSetReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		if _, ok := model.ParseNodeStatus(r.Status); !ok {
			return nil, badRequest("status must be active, excluded or retiring")
		}
		return a.ServerSet(ctx, r.Name, r.Status, r.Force)
	}))
	d.Register("server.upgrade", adminLongMethod(c, func(r *serverUpgradeReq) string { return r.OperationID },
		func(r *serverUpgradeReq) (*netOp, error) {
			if !r.All && len(r.Names) == 0 {
				return nil, badRequest("names or all is required")
			}
			if r.All && len(r.Names) > 0 {
				return nil, badRequest("names and all exclude each other")
			}
			op, err := c.activeOp(true)
			if err != nil {
				return nil, err
			}
			if !op.a.Home.Initialized() {
				return op.fail(callapi.Errorf(adminops.CodeNotInitialized, "no cluster yet: create one first"))
			}
			if !op.a.Home.HasClusterSSH() {
				return op.fail(callapi.Errorf(adminops.CodeNoSSHKey, "this app was added as an admin without server login: it cannot upgrade servers"))
			}
			// One upgrade at a time: it goes server by server.
			op.key = "server.upgrade"
			return op, nil
		},
		func(ctx context.Context, op *netOp, r *serverUpgradeReq) (any, error) {
			return op.a.ServerUpgrade(ctx, adminops.ServerUpgradeRequest{Names: r.Names, All: r.All})
		}))

	// client
	d.Register("client.add", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *clientAddReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		l, err := r.limits()
		if err != nil {
			return nil, err
		}
		return a.ClientAdd(ctx, r.Name, l)
	}))
	d.Register("client.set", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *clientSetReq) (any, error) {
		if err := required("client", r.Client); err != nil {
			return nil, err
		}
		l, err := r.limits()
		if err != nil {
			return nil, err
		}
		return a.ClientSet(ctx, r.Client, l)
	}))
	d.Register("client.list", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) {
		l, err := a.ClientList(ctx)
		return wrap("clients", l, err)
	}))
	for _, action := range []string{adminops.ActionPause, adminops.ActionResume, adminops.ActionRevoke} {
		d.Register("client."+action, adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *clientReq) (any, error) {
			if err := required("client", r.Client); err != nil {
				return nil, err
			}
			return a.ClientSetStatus(ctx, r.Client, action)
		}))
	}

	// device
	d.Register("device.add", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *deviceAddReq) (any, error) {
		if err := required("client", r.Client); err != nil {
			return nil, err
		}
		if r.InviteTTLSec < 0 {
			return nil, badRequest("invite_ttl_sec must be positive")
		}
		return a.DeviceAdd(ctx, adminops.DeviceAddRequest{Client: r.Client, Name: r.Name, Type: r.Type, Invite: r.Invite,
			InviteTTL: time.Duration(r.InviteTTLSec) * time.Second})
	}))
	d.Register("device.invite", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *deviceInviteReq) (any, error) {
		if err := required("device", r.Device); err != nil {
			return nil, err
		}
		if r.TTLSec < 0 {
			return nil, badRequest("ttl_sec must be positive")
		}
		return a.DeviceInvite(ctx, adminops.DeviceInviteRequest{Device: r.Device, TTL: time.Duration(r.TTLSec) * time.Second, Reset: r.Reset})
	}))
	d.Register("device.list", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *deviceListReq) (any, error) {
		l, err := a.DeviceList(ctx, r.Client)
		return wrap("devices", l, err)
	}))
	d.Register("device.links", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *deviceReq) (any, error) {
		if err := required("device", r.Device); err != nil {
			return nil, err
		}
		id, links, err := a.DeviceLinks(ctx, r.Device)
		if err != nil {
			return nil, err
		}
		return map[string]any{"device_id": id, "links": links}, nil
	}))
	d.Register("device.revoke", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *deviceReq) (any, error) {
		if err := required("device", r.Device); err != nil {
			return nil, err
		}
		id, name, err := a.DeviceRevoke(ctx, r.Device)
		if err != nil {
			return nil, err
		}
		return map[string]string{"device_id": id, "name": name}, nil
	}))

	// usage
	d.Register("usage.list", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *usageReq) (any, error) {
		if r.Period == "" {
			r.Period = time.Now().UTC().Format("2006-01")
		} else if _, err := time.Parse("2006-01", r.Period); err != nil {
			return nil, badRequest("period must be YYYY-MM")
		}
		rows, err := a.Usage(ctx, r.Period)
		if err != nil {
			return nil, err
		}
		return map[string]any{"period": r.Period, "rows": rows}, nil
	}))

	// admin keys
	d.Register("admin.list", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) {
		l, err := a.AdminList(ctx)
		return wrap("admins", l, err)
	}))
	d.Register("admin.revoke", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminRevokeReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRevoke(ctx, r.Key, r.Discard, r.Keep)
	}))
	d.Register("admin.revoke_plan", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminRevokePlanReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRevokePlan(ctx, r.Key, r.Discard)
	}))
	d.Register("admin.rename", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminRenameReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRename(ctx, r.Key, r.Name)
	}))

	// second admin devices: the main device (root key)
	d.Register("admin.pair", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminPairReq) (any, error) {
		if r.TTLSec < 0 {
			return nil, badRequest("ttl_sec must be positive")
		}
		return a.AdminPair(ctx, adminops.PairRequest{Name: r.Name, SSH: r.SSH, TTL: time.Duration(r.TTLSec) * time.Second})
	}))
	d.Register("admin.pairings", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) {
		l, err := a.AdminPairings(ctx)
		return wrap("pairings", l, err)
	}))
	d.Register("admin.pair_cancel", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *pairingReq) (any, error) {
		if err := required("pairing_id", r.PairingID); err != nil {
			return nil, err
		}
		if err := a.AdminPairCancel(ctx, r.PairingID); err != nil {
			return nil, err
		}
		return map[string]any{"pairing_id": r.PairingID, "cancelled": true}, nil
	}))
	d.Register("admin.inspect_request", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminRequestReq) (any, error) {
		if err := required("request", r.Request); err != nil {
			return nil, err
		}
		return a.AdminInspectRequest(ctx, r.Request)
	}))
	d.Register("admin.grant", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *adminGrantReq) (any, error) {
		if err := required("request", r.Request); err != nil {
			return nil, err
		}
		return a.AdminGrant(ctx, r.Request, r.Name)
	}))

	// second admin devices: the new device
	d.Register("admin.inspect_link", method(c, func(ctx context.Context, r *linkReq) (any, error) {
		if err := required("link", r.Link); err != nil {
			return nil, err
		}
		return adminops.InspectAdminInvite(r.Link)
	}))

	// xray for servers
	d.Register("xray.prepare", longMethod(c, func(r *xrayPrepareReq) string { return r.OperationID },
		func(r *xrayPrepareReq) (string, error) {
			if len(r.Arch) == 0 {
				r.Arch = []string{"amd64", "arm64"}
			}
			for _, arch := range r.Arch {
				if _, ok := version.XrayAssets[arch]; !ok {
					return "", badRequest("no pinned xray build for linux/%s", arch)
				}
			}
			return "xray.prepare", nil
		},
		func(ctx context.Context, r *xrayPrepareReq) (any, error) {
			// The archives are the device's (the cache), not a network's.
			_, a, err := c.nets.active()
			if err != nil {
				return nil, err
			}
			l, err := a.PrepareXray(ctx, r.Arch)
			return wrap("assets", l, err)
		}))

	// profile (client side)
	d.Register("profile.inspect", method(c, func(ctx context.Context, r *linkReq) (any, error) { return c.inspectInvite(r.Link) }))
	d.Register("profile.accept", method(c, func(ctx context.Context, r *acceptReq) (any, error) {
		link := strings.TrimSpace(r.Link)
		if _, err := profile.ParseInviteLink(link); err != nil {
			return nil, callapi.Errorf(CodeInviteInvalid, "not a valid kvn invite link: %v", err)
		}
		// The accepted access becomes the active one: the VPN of this core
		// runs the active access's profile, so the app stops it first
		// (simplest and predictable) and starts it again afterwards.
		if c.vpnRunning() {
			return nil, callapi.Errorf(vpnhost.CodeRunning, "the VPN is on; stop it before accepting an invite")
		}
		_, before, _ := c.accesses.Active()
		id, st, err := c.accesses.Accept(link)
		if err != nil {
			return nil, err
		}
		if id != before {
			c.vpn.ResetServers()
		}
		c.d.Emit("profile.list_changed", c.listEvent())
		return c.profileResult(id, st, nil)
	}))
	d.Register("profile.refresh", method(c, func(ctx context.Context, r *refreshReq) (any, error) {
		cl, id, active, err := c.access(r.ID)
		if err != nil {
			return nil, err
		}
		var st string
		e := c.vpn.RunningWith(vpnhost.SourceEnrolled)
		node, ok := strings.CutPrefix(r.Server, "vless:")
		switch {
		case e != nil && id == c.runningAccess():
			st, err = cl.RefreshThrough(e)
		case ok && node != "" && active:
			st, err = cl.RefreshFrom(node)
		default:
			st, err = cl.Refresh()
		}
		return c.profileResult(id, st, err)
	}))
	d.Register("profile.state", method(c, func(ctx context.Context, _ *empty) (any, error) {
		cl, _, err := c.accesses.Active()
		if err != nil {
			return nil, err
		}
		s, err := cl.State()
		if err != nil {
			return nil, err
		}
		return json.RawMessage(s), nil
	}))
	d.Register("profile.list", method(c, func(ctx context.Context, _ *empty) (any, error) { return c.list() }))
	d.Register("profile.use", method(c, func(ctx context.Context, r *accessReq) (any, error) {
		if err := required("id", r.ID); err != nil {
			return nil, err
		}
		if _, err := c.accesses.Get(r.ID); err != nil {
			return nil, err
		}
		_, before, _ := c.accesses.Active()
		if r.ID == before {
			return c.list()
		}
		if c.vpnRunning() {
			return nil, callapi.Errorf(vpnhost.CodeRunning, "the VPN is on; stop it before switching to another connection")
		}
		if err := c.accesses.Use(r.ID); err != nil {
			return nil, err
		}
		c.activeChanged()
		return c.list()
	}))
	d.Register("profile.remove", method(c, func(ctx context.Context, r *accessReq) (any, error) {
		if err := required("id", r.ID); err != nil {
			return nil, err
		}
		if _, err := c.accesses.Get(r.ID); err != nil {
			return nil, err
		}
		_, before, _ := c.accesses.Active()
		if r.ID == before && c.vpnRunning() {
			return nil, callapi.Errorf(vpnhost.CodeRunning, "the VPN is on with this connection; stop it before removing it")
		}
		if _, err := c.accesses.Remove(r.ID); err != nil {
			return nil, err
		}
		if r.ID == before {
			c.activeChanged()
		} else {
			c.d.Emit("profile.list_changed", c.listEvent())
		}
		return c.list()
	}))

	// vpn (vpn.start, vpn.stop, vpn.state are registered by vpnhost)
	d.Register("vpn.config", method(c, func(ctx context.Context, r *vpnConfigReq) (any, error) {
		cl, _, err := c.accesses.Active()
		if err != nil {
			return nil, err
		}
		p, err := cl.EngineProfile()
		if err != nil {
			return nil, err
		}
		if r.WithoutRouting {
			pp, err := profile.Parse([]byte(p))
			if err != nil {
				return nil, err
			}
			pp.Routing = profile.Routing{}
			b, err := pp.JSON()
			if err != nil {
				return nil, err
			}
			p = string(b)
		}
		return map[string]any{"profile": json.RawMessage(p)}, nil
	}))
}

func wrap[T any](key string, list []T, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []T{}
	}
	return map[string]any{key: list}, nil
}

// profileResult returns the new state of access id. For the active
// access it emits profile.changed; a VPN running that access's profile
// gets the device's profile as it is now (servers may have come or gone:
// vpnhost.UpdateProfile). An inactive access's refresh changes neither:
// the platforms act on profile.changed (a state without access stops
// their VPN).
func (c *Core) profileResult(id, stateJSON string, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	st := json.RawMessage(stateJSON)
	if _, active, _ := c.accesses.Active(); active == id {
		c.d.Emit("profile.changed", map[string]any{"id": id, "state": st})
	}
	if id == c.runningAccess() && c.vpn.RunningWith(vpnhost.SourceEnrolled) != nil {
		if cl, err := c.accesses.Get(id); err == nil {
			if p, err := cl.EngineProfile(); err == nil {
				c.vpn.UpdateProfile(p)
			}
		}
	}
	c.networkRulesSeen(id)
	return st, nil
}

// networkRulesSeen follows the network's rules of access id after a
// profile came: when they changed since this core last looked (or it
// has not looked yet), routing.changed with "source": "network" (the
// engine already got the new profile) and the network's lists without
// content are downloaded.
func (c *Core) networkRulesSeen(id string) {
	cl, err := c.accesses.Get(id)
	if err != nil {
		return
	}
	nr, err := cl.NetworkRules()
	if err != nil {
		return
	}
	c.netMu.Lock()
	if c.netStamps == nil {
		c.netStamps = map[string]string{}
	}
	prev, seen := c.netStamps[id]
	c.netStamps[id] = nr.Stamp
	c.netMu.Unlock()
	if seen && prev == nr.Stamp {
		return
	}
	if seen {
		c.d.Emit("routing.changed", map[string]string{"id": id, "source": "network"})
	}
	if nr.Rules == nil {
		return
	}
	if info, err := c.routingInfo(cl, id); err == nil {
		info.Device.Lists = nil // only the network's here
		c.fetchNew(cl, id, info)
	}
}

// activeChanged tells the platforms and the UI that another access is
// active (or none): profile.changed with its state (without one if there
// is none or it cannot be read), profile.list_changed; the servers checked
// for the previous access are forgotten.
func (c *Core) activeChanged() {
	c.vpn.ResetServers()
	ev := map[string]any{"id": ""}
	if cl, id, err := c.accesses.Active(); err == nil {
		ev["id"] = id
		if s, err := cl.State(); err == nil {
			ev["state"] = json.RawMessage(s)
		}
	}
	c.d.Emit("profile.changed", ev)
	c.d.Emit("profile.list_changed", c.listEvent())
}

func (c *Core) listEvent() map[string]any {
	ids := []string{}
	active := ""
	if l, err := c.accesses.List(); err == nil {
		for _, a := range l {
			ids = append(ids, a.ID)
			if a.Active {
				active = a.ID
			}
		}
	}
	return map[string]any{"active": active, "ids": ids}
}

// accessInfo is an entry of profile.list.
type accessInfo struct {
	ID      string          `json:"id"`
	Active  bool            `json:"active"`
	AddedAt time.Time       `json:"added_at"`
	State   json.RawMessage `json:"state,omitempty"`
	Error   *callapi.Error  `json:"error,omitempty"`
}

func (c *Core) list() (any, error) {
	l, err := c.accesses.List()
	if err != nil {
		return nil, err
	}
	out := []accessInfo{}
	active := ""
	for _, a := range l {
		e := accessInfo{ID: a.ID, Active: a.Active, AddedAt: a.AddedAt}
		if a.Active {
			active = a.ID
		}
		if s, err := a.Client.State(); err == nil {
			e.State = json.RawMessage(s)
		} else {
			code := classify(err)
			if code == "" {
				code = callapi.CodeFailed
			}
			e.Error = &callapi.Error{Code: code, Message: err.Error()}
		}
		out = append(out, e)
	}
	return map[string]any{"accesses": out, "active": active}, nil
}

// access resolves a request's access ID: empty is the active one.
func (c *Core) access(id string) (cl *client.Client, resolved string, active bool, err error) {
	cl, cur, err := c.accesses.Active()
	if id == "" || id == cur {
		return cl, cur, true, err
	}
	cl, err = c.accesses.Get(id)
	return cl, id, false, err
}

// vpnRunning reports whether this core's VPN runs (or starts) with an
// access's profile.
func (c *Core) vpnRunning() bool {
	st := c.vpn.Status()
	return st.Source == vpnhost.SourceEnrolled && st.State != "stopped" && st.State != "failed"
}

// runningAccess is the access the VPN of this core was last started with.
func (c *Core) runningAccess() string {
	c.vpnMu.Lock()
	defer c.vpnMu.Unlock()
	return c.vpnAccess
}

// vpnProfile picks the profile for vpn.start: the request's, else the
// active access's.
func (c *Core) vpnProfile(req *vpnhost.StartRequest) (string, string, error) {
	if len(req.Profile) > 0 {
		return string(req.Profile), vpnhost.SourceRequest, nil
	}
	cl, id, err := c.accesses.Active()
	if err != nil {
		return "", "", err
	}
	p, err := cl.EngineProfile()
	if err != nil {
		return "", "", err
	}
	c.vpnMu.Lock()
	c.vpnAccess = id
	c.vpnMu.Unlock()
	// Lists due are updated through the tunnel once it runs.
	time.AfterFunc(5*time.Second, c.nudgeLists)
	return p, vpnhost.SourceEnrolled, nil
}

// inviteInfo is what an invite link says, for showing before accepting.
type inviteInfo struct {
	ClusterID string `json:"cluster_id"`
	DeviceID  string `json:"device_id"`
	// AccessID: the stored access accepting it would update (the same
	// network and device, or an ended access of that network); empty: it
	// would be added.
	AccessID  string       `json:"access_id,omitempty"`
	ExpiresAt time.Time    `json:"expires_at"`
	Expired   bool         `json:"expired"`
	Nodes     []inviteNode `json:"nodes"`
}

type inviteNode struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	SNI     string `json:"sni"`
}

func (c *Core) inspectInvite(link string) (any, error) {
	link = strings.TrimSpace(link)
	inv, err := profile.ParseInviteLink(link)
	if err != nil {
		return nil, callapi.Errorf(CodeInviteInvalid, "not a valid kvn invite link: %v", err)
	}
	out := inviteInfo{ClusterID: inv.ClusterID(), DeviceID: inv.DeviceID, ExpiresAt: inv.ExpiresAt,
		Expired: !time.Now().Before(inv.ExpiresAt), Nodes: []inviteNode{}}
	out.AccessID, _ = c.accesses.Match(link)
	for _, n := range inv.Nodes {
		out.Nodes = append(out.Nodes, inviteNode{Address: n.Address, Port: n.Port, SNI: n.SNI})
	}
	return out, nil
}
