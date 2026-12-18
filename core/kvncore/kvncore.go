// Package kvncore is the kvn core as the app sees it (docs/M2.md, section
// 4): one call entry point, Call(method, requestJSON) returning a JSON
// envelope, and one stream of JSON events. It covers the admin side
// (cluster, servers over SSH, clients, devices, invites, usage, admin
// keys), the client side (accept an invite, refresh the profile) and the
// VPN engine (start/stop in the app process: Android and proxy mode).
//
// On Apple the engine runs in the Network Extension process; there use
// package kvntunnel (engine only, much smaller), feeding it the profile
// from vpn.config.
//
// Every method, its request and response, events and error codes:
// docs/CORE-API.md.
//
// Threads: Call blocks until the method finishes (long methods start an
// operation and return its ID at once), so call it off the UI thread; it
// is safe to call concurrently. Events arrive in order on one goroutine
// that is not the main thread.
//
// Storage: everything lives in base_dir (the app's private directory).
// The private keys (admin key, cluster SSH key, device keys) and the data
// files (admin records, servers, configuration, recovery state; the
// client's access list and the state of each access) are sealed with the 32-byte storage key the platform
// keeps in Keychain/Keystore and passes to Open (package
// kvn/internal/secret; storage.go). The SSH password of server.add is
// used for the login only: never stored, logged, put into events or error
// messages.
package kvncore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"kvn/core/client"
	"kvn/core/engine"
	"kvn/core/internal/admintunnel"
	"kvn/core/internal/callapi"
	"kvn/core/internal/netrouting"
	"kvn/core/internal/vpnhost"
	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/adminops"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/secret"
	"kvn/internal/version"
	"kvn/internal/xraydist"
)

// EventListener receives events as JSON strings
// ({"seq":..,"type":..,"time":..,"data":{..}}), in order, from one
// goroutine (not the main thread). It must not call Close.
type EventListener interface {
	OnEvent(eventJSON string)
}

// SocketProtector keeps the engine's sockets out of the VPN (Android:
// VpnService.protect).
type SocketProtector interface {
	Protect(fd int32) bool
}

// Core error codes, besides those of the call machinery (callapi), the
// admin library (adminops) and the VPN host (vpnhost).
const (
	CodeWrongStorageKey = "wrong_storage_key"
	// CodeStorageCorrupt: a file of the app's data exists but cannot be
	// read (damaged or changed). The admin's data: root recovery
	// (cluster.recover sets the damaged files aside); the client's: a new
	// invite (profile.accept replaces the damaged state).
	CodeStorageCorrupt  = "storage_corrupt"
	CodeNotEnrolled     = "not_enrolled"
	CodeAlreadyEnrolled = "already_enrolled"
	CodeInviteInvalid   = clientapi.CodeInviteInvalid
	CodeInviteExpired   = clientapi.CodeInviteExpired
	CodeInviteUsed      = clientapi.CodeInviteUsed
	CodeRateLimited     = clientapi.CodeRateLimited
	// CodeNodeRefused: the node refused a signed device request
	// (unauthorized, wrong node).
	CodeNodeRefused = "node_refused"
	// CodeStorage: base_dir cannot be used.
	CodeStorage = "storage"
	// The login key of server.add or cluster.recover (identity_pem) is
	// encrypted and identity_passphrase is missing, or does not open it, or
	// the key's format or encryption cannot be read.
	CodeIdentityPassphraseNeeded = "identity_passphrase_needed"
	CodeIdentityPassphraseWrong  = "identity_passphrase_wrong"
	CodeIdentityUnsupported      = "identity_unsupported"
)

// config is the JSON passed to Open (docs/CORE-API.md).
type config struct {
	// BaseDir is the app's private directory (absolute).
	BaseDir string `json:"base_dir"`
	// AgentDir holds kvn-agent-linux-{amd64,arm64} (or .gz) for server.add.
	AgentDir string `json:"agent_dir,omitempty"`
	// XrayDir holds the node's pinned xray release archives
	// (Xray-linux-64.zip, Xray-linux-arm64-v8a.zip), e.g. bundled with
	// the app; read only, like KVN_XRAY_CACHE.
	XrayDir string `json:"xray_dir,omitempty"`
	// XrayDownload allows downloading a missing archive from GitHub into
	// base_dir/cache (default true); false: only xray_dir is used.
	XrayDownload *bool `json:"xray_download,omitempty"`
}

// Core is an opened kvn core.
type Core struct {
	cfg      config
	d        *callapi.Dispatcher
	nets     *networks
	accesses *client.Accesses
	vpn      *vpnhost.Host

	vpnMu sync.Mutex
	// vpnAccess is the access whose profile the VPN of this core was last
	// started with: its refreshes update the running VPN, and the link
	// monitor checks through it.
	vpnAccess string

	// listNudge makes the schedule of list updates look now (lists.go).
	listNudge chan struct{}
	// netStamps: the version of each access's network rules this core
	// last saw with a profile (methods.go, networkRulesSeen).
	netMu     sync.Mutex
	netStamps map[string]string
}

// openError is an Open failure; its message is the error JSON.
type openError struct{ e callapi.Error }

func (o *openError) Error() string { b, _ := json.Marshal(o.e); return string(b) }

func openErr(code, msg string) error { return &openError{callapi.Error{Code: code, Message: msg}} }

// Open opens (creating if needed) the core in the directory configJSON
// names, with the platform's storage key (32 bytes). The error's message
// is the same error JSON as in responses ({"code":..,"message":..}); a
// key that does not open the existing storage gives "wrong_storage_key".
// listener may be nil.
func Open(configJSON string, storageKey []byte, listener EventListener) (*Core, error) {
	var cfg config
	if err := callapi.Decode([]byte(configJSON), &cfg); err != nil {
		return nil, openErr(callapi.CodeBadRequest, err.Error())
	}
	var deliver func(string)
	if listener != nil {
		deliver = listener.OnEvent
	}
	return open(cfg, storageKey, deliver)
}

func open(cfg config, storageKey []byte, deliver func(string)) (*Core, error) {
	if cfg.BaseDir == "" || !filepath.IsAbs(cfg.BaseDir) {
		return nil, openErr(callapi.CodeBadRequest, "base_dir must be an absolute path")
	}
	sealed, err := secret.NewSealed(storageKey)
	if err != nil {
		return nil, openErr(callapi.CodeBadRequest, err.Error())
	}
	if err := os.MkdirAll(cfg.BaseDir, 0o700); err != nil {
		return nil, openErr(CodeStorage, err.Error())
	}
	if err := openStorage(cfg.BaseDir, sealed); err != nil {
		return nil, err
	}
	acc, err := client.OpenAccesses(filepath.Join(cfg.BaseDir, "client"), sealed, func(dir string) client.KeyStore {
		return &sealedKeyStore{s: sealed, path: filepath.Join(dir, client.DeviceKeyFile)}
	})
	if err != nil {
		return nil, openErr(CodeStorage, err.Error())
	}
	xray := &xraydist.Source{Override: cfg.XrayDir, Cache: xraydist.CacheDir(cfg.BaseDir)}
	if cfg.XrayDownload != nil && !*cfg.XrayDownload {
		xray.Cache = "" // only xray_dir: no cache, no download
	}
	newAdmin := func(dir string) *adminops.Admin {
		ops := adminops.New(&admin.Home{Dir: dir, Secrets: sealed, Data: sealed})
		ops.Xray = xray
		ops.Platform = platform()
		// Everyday admin work goes inside VLESS, SSH stays for installing,
		// upgrading and uninstalling (docs/M3.md, 7.7).
		ops.Tunnel = admintunnel.Open
		ops.AgentBinary = func(goarch string) ([]byte, error) {
			if cfg.AgentDir == "" {
				return nil, &adminops.Error{Code: adminops.CodeAgentBinary, Err: errors.New("no agent_dir configured: the kvn-agent binaries are needed to set up a server")}
			}
			return adminops.AgentBinaryFromDir(cfg.AgentDir, goarch)
		}
		return ops
	}
	nets, err := newNetworks(cfg.BaseDir, sealed, newAdmin)
	if err != nil {
		return nil, openErr(CodeStorage, err.Error())
	}
	c := &Core{cfg: cfg, nets: nets, accesses: acc}
	c.d = callapi.NewDispatcher(deliver, classify)
	c.vpn = vpnhost.New(c.d.Emit)
	c.vpn.SetProber(c.probe)
	c.vpn.SetPinStore(activePins{acc})
	c.vpn.SetCandidateCheck(acc.Probe)
	c.vpn.Register(c.d, c.vpnProfile)
	c.register()
	c.registerRouting()
	c.registerLists()
	c.registerClusterRouting()
	return c, nil
}

// Call runs a method and returns the JSON response envelope:
// {"result": ...} or {"error": {"code": ..., "message": ...}}, with an
// optional "log" array. It never fails otherwise.
func (c *Core) Call(method, requestJSON string) string { return c.d.Call(method, requestJSON) }

// SetSocketProtector sets the protector for the engine's sockets (Android;
// call before vpn.start). nil removes it.
func (c *Core) SetSocketProtector(p SocketProtector) {
	if p == nil {
		engine.SetSocketProtector(nil)
		return
	}
	engine.SetSocketProtector(p)
}

// Close stops the VPN, cancels running operations (waiting up to 10 s for
// them), delivers the remaining events and releases the core.
func (c *Core) Close() {
	c.vpn.Stop()
	c.d.Close(10 * time.Second)
}

// probeCallTimeout bounds each call of a link probe: through the running
// tunnel, then (if that fails) through the enrollment user.
const probeCallTimeout = 10 * time.Second

// probe is the link monitor's probe (vpnhost.Prober): a profile refresh
// through the running tunnel. It tells "the node answers" from "access
// lost" (the node says why through the enrollment user; profile.changed
// carries it to the platform, which stops the VPN) from "no answer".
func (c *Core) probe(ctx context.Context, e *engine.Engine) vpnhost.ProbeResult {
	id := c.runningAccess()
	cl, err := c.accesses.Get(id)
	if err != nil {
		return vpnhost.ProbeDown
	}
	st, err := cl.CheckThrough(ctx, e, probeCallTimeout)
	if err != nil {
		if client.NodeAnswered(err) {
			return vpnhost.ProbeUp
		}
		return vpnhost.ProbeDown
	}
	c.profileResult(id, st, nil)
	var s struct {
		Status struct {
			State string `json:"state"`
		} `json:"status"`
	}
	if json.Unmarshal([]byte(st), &s) == nil && s.Status.State != clientapi.StateActive {
		return vpnhost.ProbeAccessLost
	}
	return vpnhost.ProbeUp
}

// platform is what this app is in its admin requests (docs/ADMINS.md,
// 3.2): the app runs on Android and macOS.
func platform() string {
	if runtime.GOOS == "android" {
		return adminlink.PlatformAndroid
	}
	return adminlink.PlatformMacOS
}

// Version is the kvn version.
func Version() string { return version.Version }

// sealedKeyStore keeps the device key sealed (client.KeyStore).
type sealedKeyStore struct {
	s    *secret.Sealed
	path string
}

func (k *sealedKeyStore) LoadDeviceKey() ([]byte, error) {
	b, err := k.s.Read(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (k *sealedKeyStore) SaveDeviceKey(seed []byte) error { return k.s.Write(k.path, seed) }

// activePins keeps the chosen server with the active access
// (vpnhost.PinStore): each access has its own.
type activePins struct{ a *client.Accesses }

func (p activePins) Pinned() (string, error) {
	cl, _, err := p.a.Active()
	if err != nil {
		return "", err
	}
	return cl.Pinned()
}

func (p activePins) SetPinned(server string) error {
	cl, _, err := p.a.Active()
	if err != nil {
		return err
	}
	return cl.SetPinned(server)
}

// classify maps errors of the libraries to codes.
func classify(err error) string {
	if code := adminops.CodeOf(err); code != "" {
		return code
	}
	var ce *clientapi.Error
	switch {
	// The storage key was proven at Open (storage.check): a file that
	// does not open now is damaged or was changed.
	case errors.Is(err, admin.ErrCorrupt), errors.Is(err, client.ErrCorruptState),
		errors.Is(err, secret.ErrDecrypt), errors.Is(err, secret.ErrNotSealed):
		return CodeStorageCorrupt
	case errors.As(err, new(*profile.LimitError)), errors.As(err, new(*model.RoutingLimitError)):
		return CodeLimitExceeded
	case errors.As(err, new(*netrouting.Error)):
		var ne *netrouting.Error
		errors.As(err, &ne)
		return ne.Code
	case errors.Is(err, routing.ErrInvalid):
		return CodeListInvalid
	case errors.Is(err, client.ErrAppsEmpty):
		return CodeAppsEmpty
	case errors.Is(err, client.ErrNotEnrolled):
		return CodeNotEnrolled
	case errors.Is(err, client.ErrNoAccess):
		return callapi.CodeNotFound
	case errors.Is(err, client.ErrAlreadyEnrolled):
		return CodeAlreadyEnrolled
	case errors.Is(err, client.ErrInviteExpired):
		return CodeInviteExpired
	case errors.As(err, &ce):
		switch ce.Code {
		case clientapi.CodeInviteInvalid, clientapi.CodeInviteExpired, clientapi.CodeInviteUsed, clientapi.CodeRateLimited:
			return ce.Code
		}
		return CodeNodeRefused
	}
	return ""
}
