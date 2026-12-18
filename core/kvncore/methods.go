package kvncore

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/core/client"
	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/vpnhost"
	"kvn/core/profile"
	"kvn/internal/admin"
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
		x.emit("record.overwritten", o)
	}
}

func (c *Core) withReporter(ctx context.Context, r *callapi.Reporter) context.Context {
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

func required(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return badRequest("%s is required", field)
	}
	return nil
}

func (c *Core) register() {
	d, a := c.d, c.admin
	d.Register("core.version", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"version": version.Version, "xray_core": engine.CoreVersion(), "xray_node": version.Xray,
			"api": callapi.APIVersion, "surface": "full"}, nil
	}))
	d.Register("core.methods", callapi.SimpleMethod(func() (any, error) {
		return map[string]any{"methods": d.Methods()}, nil
	}))

	// cluster
	d.Register("cluster.create", method(c, func(ctx context.Context, r *clusterCreateReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		return a.CreateCluster(ctx, strings.TrimSpace(r.Name))
	}))
	d.Register("cluster.state", method(c, func(ctx context.Context, _ *empty) (any, error) { return a.ClusterState(ctx) }))
	d.Register("cluster.rename", method(c, func(ctx context.Context, r *clusterCreateReq) (any, error) {
		return a.ClusterRename(ctx, r.Name)
	}))
	d.Register("cluster.recover", longMethod(c, func(r *recoverReq) string { return r.OperationID },
		func(r *recoverReq) (string, error) {
			// A home that cannot be read is no cluster to keep: recovery
			// sets it aside (below) and starts a new one.
			if a.Home.Initialized() && !a.RecoveryContinues() && !errors.Is(a.Home.Check(), admin.ErrCorrupt) {
				return "", callapi.Errorf(adminops.CodeAlreadyInitialized, "this app already has a cluster; recovery makes a new one")
			}
			return "cluster.recover", r.validate()
		},
		func(ctx context.Context, r *recoverReq) (any, error) {
			req, err := r.request()
			if err != nil {
				return nil, err
			}
			aside := a.Home.Dir + ".damaged-" + time.Now().UTC().Format("20060102T150405Z")
			if _, err := a.SetAsideDamagedHome(ctx, aside); err != nil {
				return nil, err
			}
			return a.Recover(ctx, req)
		}))

	d.Register("cluster.takeover", longMethod(c, func(r *takeoverReq) string { return r.OperationID },
		func(r *takeoverReq) (string, error) {
			// The same key as cluster.recover: one at a time.
			return "cluster.recover", a.CheckTakeover()
		},
		func(ctx context.Context, r *takeoverReq) (any, error) {
			aside := a.Home.Dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
			return a.Takeover(ctx, aside)
		}))

	// server
	d.Register("server.add", longMethod(c, func(r *serverAddReq) string { return r.OperationID },
		func(r *serverAddReq) (string, error) {
			if err := r.validate(); err != nil {
				return "", err
			}
			if !a.Home.Initialized() {
				return "", callapi.Errorf(adminops.CodeNotInitialized, "no cluster yet: create one first")
			}
			if !a.Home.HasClusterSSH() {
				return "", callapi.Errorf(adminops.CodeNoSSHKey, "this app was added as an admin without server login: it cannot install servers")
			}
			return "server.add:" + adminops.ServerAddRequest{LoginRequest: adminops.LoginRequest{Host: r.Host, Port: r.Port}}.Key(), nil
		},
		func(ctx context.Context, r *serverAddReq) (any, error) {
			login, err := r.login()
			if err != nil {
				return nil, err
			}
			return a.ServerAdd(ctx, adminops.ServerAddRequest{LoginRequest: login, Name: r.Name, Address: r.Address,
				VLESSPort: r.VLESSPort, SNI: r.SNI, Dest: r.Dest, SkipUpgrade: r.SkipUpgrade})
		}))
	d.Register("server.list", method(c, func(ctx context.Context, _ *empty) (any, error) {
		l, err := a.ServerList(ctx)
		return wrap("servers", l, err)
	}))
	d.Register("server.status", method(c, func(ctx context.Context, r *serverStatusReq) (any, error) {
		l, err := a.ServerStatus(ctx, r.Name)
		return wrap("servers", l, err)
	}))
	d.Register("server.remove", method(c, func(ctx context.Context, r *serverRemoveReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		return a.ServerRemove(ctx, adminops.ServerRemoveRequest{Name: r.Name, Compromised: r.Compromised, KeepFiles: r.KeepFiles, Force: r.Force})
	}))
	d.Register("server.set", method(c, func(ctx context.Context, r *serverSetReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		if _, ok := model.ParseNodeStatus(r.Status); !ok {
			return nil, badRequest("status must be active, excluded or retiring")
		}
		return a.ServerSet(ctx, r.Name, r.Status, r.Force)
	}))
	d.Register("server.upgrade", longMethod(c, func(r *serverUpgradeReq) string { return r.OperationID },
		func(r *serverUpgradeReq) (string, error) {
			if !r.All && len(r.Names) == 0 {
				return "", badRequest("names or all is required")
			}
			if r.All && len(r.Names) > 0 {
				return "", badRequest("names and all exclude each other")
			}
			if !a.Home.Initialized() {
				return "", callapi.Errorf(adminops.CodeNotInitialized, "no cluster yet: create one first")
			}
			if !a.Home.HasClusterSSH() {
				return "", callapi.Errorf(adminops.CodeNoSSHKey, "this app was added as an admin without server login: it cannot upgrade servers")
			}
			// One upgrade at a time: it goes server by server.
			return "server.upgrade", nil
		},
		func(ctx context.Context, r *serverUpgradeReq) (any, error) {
			return a.ServerUpgrade(ctx, adminops.ServerUpgradeRequest{Names: r.Names, All: r.All})
		}))

	// client
	d.Register("client.add", method(c, func(ctx context.Context, r *clientAddReq) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		l, err := r.limits()
		if err != nil {
			return nil, err
		}
		return a.ClientAdd(ctx, r.Name, l)
	}))
	d.Register("client.set", method(c, func(ctx context.Context, r *clientSetReq) (any, error) {
		if err := required("client", r.Client); err != nil {
			return nil, err
		}
		l, err := r.limits()
		if err != nil {
			return nil, err
		}
		return a.ClientSet(ctx, r.Client, l)
	}))
	d.Register("client.list", method(c, func(ctx context.Context, _ *empty) (any, error) {
		l, err := a.ClientList(ctx)
		return wrap("clients", l, err)
	}))
	for _, action := range []string{adminops.ActionPause, adminops.ActionResume, adminops.ActionRevoke} {
		d.Register("client."+action, method(c, func(ctx context.Context, r *clientReq) (any, error) {
			if err := required("client", r.Client); err != nil {
				return nil, err
			}
			return a.ClientSetStatus(ctx, r.Client, action)
		}))
	}

	// device
	d.Register("device.add", method(c, func(ctx context.Context, r *deviceAddReq) (any, error) {
		if err := required("client", r.Client); err != nil {
			return nil, err
		}
		if r.InviteTTLSec < 0 {
			return nil, badRequest("invite_ttl_sec must be positive")
		}
		return a.DeviceAdd(ctx, adminops.DeviceAddRequest{Client: r.Client, Name: r.Name, Type: r.Type, Invite: r.Invite,
			InviteTTL: time.Duration(r.InviteTTLSec) * time.Second})
	}))
	d.Register("device.invite", method(c, func(ctx context.Context, r *deviceInviteReq) (any, error) {
		if err := required("device", r.Device); err != nil {
			return nil, err
		}
		if r.TTLSec < 0 {
			return nil, badRequest("ttl_sec must be positive")
		}
		return a.DeviceInvite(ctx, adminops.DeviceInviteRequest{Device: r.Device, TTL: time.Duration(r.TTLSec) * time.Second, Reset: r.Reset})
	}))
	d.Register("device.list", method(c, func(ctx context.Context, r *deviceListReq) (any, error) {
		l, err := a.DeviceList(ctx, r.Client)
		return wrap("devices", l, err)
	}))
	d.Register("device.links", method(c, func(ctx context.Context, r *deviceReq) (any, error) {
		if err := required("device", r.Device); err != nil {
			return nil, err
		}
		id, links, err := a.DeviceLinks(ctx, r.Device)
		if err != nil {
			return nil, err
		}
		return map[string]any{"device_id": id, "links": links}, nil
	}))
	d.Register("device.revoke", method(c, func(ctx context.Context, r *deviceReq) (any, error) {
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
	d.Register("usage.list", method(c, func(ctx context.Context, r *usageReq) (any, error) {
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
	d.Register("admin.list", method(c, func(ctx context.Context, _ *empty) (any, error) {
		l, err := a.AdminList(ctx)
		return wrap("admins", l, err)
	}))
	d.Register("admin.revoke", method(c, func(ctx context.Context, r *adminRevokeReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRevoke(ctx, r.Key, r.Discard, r.Keep)
	}))
	d.Register("admin.revoke_plan", method(c, func(ctx context.Context, r *adminRevokePlanReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRevokePlan(ctx, r.Key, r.Discard)
	}))
	d.Register("admin.rename", method(c, func(ctx context.Context, r *adminRenameReq) (any, error) {
		if err := required("key", r.Key); err != nil {
			return nil, err
		}
		return a.AdminRename(ctx, r.Key, r.Name)
	}))

	// second admin devices: the main device (root key)
	d.Register("admin.pair", method(c, func(ctx context.Context, r *adminPairReq) (any, error) {
		if r.TTLSec < 0 {
			return nil, badRequest("ttl_sec must be positive")
		}
		return a.AdminPair(ctx, adminops.PairRequest{Name: r.Name, SSH: r.SSH, TTL: time.Duration(r.TTLSec) * time.Second})
	}))
	d.Register("admin.pairings", method(c, func(ctx context.Context, _ *empty) (any, error) {
		l, err := a.AdminPairings(ctx)
		return wrap("pairings", l, err)
	}))
	d.Register("admin.pair_cancel", method(c, func(ctx context.Context, r *pairingReq) (any, error) {
		if err := required("pairing_id", r.PairingID); err != nil {
			return nil, err
		}
		if err := a.AdminPairCancel(ctx, r.PairingID); err != nil {
			return nil, err
		}
		return map[string]any{"pairing_id": r.PairingID, "cancelled": true}, nil
	}))
	d.Register("admin.inspect_request", method(c, func(ctx context.Context, r *adminRequestReq) (any, error) {
		if err := required("request", r.Request); err != nil {
			return nil, err
		}
		return a.AdminInspectRequest(ctx, r.Request)
	}))
	d.Register("admin.grant", method(c, func(ctx context.Context, r *adminGrantReq) (any, error) {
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
	d.Register("admin.join", method(c, func(ctx context.Context, r *adminJoinReq) (any, error) {
		if err := required("link", r.Link); err != nil {
			return nil, err
		}
		return a.AdminJoin(ctx, adminops.JoinRequest{Link: r.Link, Name: strings.TrimSpace(r.Name), SSH: r.SSH})
	}))
	d.Register("admin.join_wait", longMethod(c, func(r *adminJoinWaitReq) string { return r.OperationID },
		func(r *adminJoinWaitReq) (string, error) {
			if a.Home.Initialized() {
				return "", callapi.Errorf(adminops.CodeAlreadyInitialized, "this app already manages a network")
			}
			if !a.Home.JoinPending() {
				return "", callapi.Errorf(adminops.CodeNotFound, "this app is not joining a network: admin.join first")
			}
			return "admin.join_wait", nil
		},
		func(ctx context.Context, r *adminJoinWaitReq) (any, error) { return a.AdminJoinWait(ctx) }))
	d.Register("admin.join_cancel", method(c, func(ctx context.Context, _ *empty) (any, error) {
		if err := a.AdminJoinCancel(ctx); err != nil {
			return nil, err
		}
		return map[string]any{"cancelled": true}, nil
	}))
	d.Register("admin.leave", method(c, func(ctx context.Context, r *adminLeaveReq) (any, error) {
		aside := a.Home.Dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
		if err := a.AdminLeave(ctx, aside, r.Force); err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(c.cfg.BaseDir, aside)
		if err != nil {
			rel = filepath.Base(aside)
		}
		return map[string]any{"aside": filepath.ToSlash(rel)}, nil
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
	d.Register("vpn.config", method(c, func(ctx context.Context, _ *empty) (any, error) {
		cl, _, err := c.accesses.Active()
		if err != nil {
			return nil, err
		}
		p, err := cl.EngineProfile()
		if err != nil {
			return nil, err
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
	return st, nil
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
