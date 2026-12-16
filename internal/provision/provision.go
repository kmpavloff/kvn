// Package provision installs kvn on a fresh Debian/Ubuntu server over SSH
// (docs/ARCHITECTURE.md, section 7). It has no terminal or CLI assumptions:
// progress is reported through a callback, so it can be driven from the
// CLI now and from the mobile app (gomobile) later.
//
// The login user is root, or a user with sudo: then a bootstrap step
// authorizes the cluster key for root via sudo and the run continues as root
// (bootstrap.go). Every step is idempotent; an interrupted run can simply be
// repeated. The password is used only for SSH authentication and sudo (on
// stdin) and is never written anywhere or included in commands, errors or
// progress messages.
package provision

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/agentapi"
	"kvn/internal/sshx"
	"kvn/internal/state"
	"kvn/internal/version"
)

// Status of a step.
type Status string

const (
	Running Status = "running"
	Done    Status = "done"
	Skipped Status = "skipped"
	Warning Status = "warning"
	Failed  Status = "failed"
	// Progress is an intermediate message of a running step, e.g. how a
	// slow download is going.
	Progress Status = "progress"
)

// Event reports progress of one step.
type Event struct {
	Step    string `json:"step"`
	Title   string `json:"title"`
	Status  Status `json:"status"`
	Message string `json:"message,omitempty"`
	// MessageID names the kind of Message (docs/CORE-API.md, section 4),
	// so that a UI can say it in its own language; MessageArgs are the
	// values in it. Both are empty for a message without an ID (an
	// unexpected error, output of a command): Message is all there is.
	MessageID   string            `json:"message_id,omitempty"`
	MessageArgs map[string]string `json:"message_args,omitempty"`
	// Server names the server of the step in operations over several
	// servers (agent upgrade, recovery of several servers); empty in a
	// server add.
	Server string `json:"server,omitempty"`
}

// Config describes one provisioning run.
type Config struct {
	// Target is the server. Target.User (default root) is the initial
	// login user: root, or a user with sudo rights.
	Target sshx.Target
	// Password is the initial login password, also used for sudo. It may be
	// empty when the cluster key already works for root (a re-run after
	// passwords were disabled).
	Password string
	// LoginKeys are extra SSH keys tried for the initial login, e.g. the
	// admin's own key that the hoster installed.
	LoginKeys []ssh.Signer
	// ClusterKey is the cluster SSH key; AuthorizedKey is its
	// authorized_keys line.
	ClusterKey    ssh.Signer
	AuthorizedKey []byte
	// HostKey verifies the server's SSH host key.
	HostKey ssh.HostKeyCallback
	// RootKey is the cluster root admin public key the agent will trust.
	RootKey ed25519.PublicKey
	// AgentBinary returns the kvn-agent binary for a GOARCH (amd64, arm64).
	AgentBinary func(goarch string) ([]byte, error)
	// XrayBinary returns the xray executable for a GOARCH (amd64, arm64),
	// obtained on the admin side (see internal/xraydist): the node never
	// downloads xray itself. It must match the pinned
	// version.XrayAssets[goarch].BinarySHA256, which the provisioner checks
	// before the upload and again on the node. It is called only when the
	// node lacks that exact binary; progress reports slow work (a
	// download) as Progress events of the xray step.
	XrayBinary func(ctx context.Context, goarch string, progress func(msg string)) ([]byte, error)
	// VLESSPort is the port the VLESS inbound will listen on.
	VLESSPort int
	// Records returns the signed records to push to the agent once it is
	// running: at least the node's own record (its certificate), plus any
	// other cluster records the admin has.
	Records func(id agentapi.Public) ([]state.Record, error)
	// SNI, if set, is used for the final TLS reachability check.
	SNI string
	// SkipUpgrade skips "apt-get upgrade" (package lists are still updated
	// and required packages installed). Meant for tests.
	SkipUpgrade bool
	// AgentVersion is the version of the agent binaries (default: this
	// kvn's version): an installed agent that is newer is not replaced.
	AgentVersion string
	// NodeID, for Upgrade, is the node the server must already run.
	NodeID string
	// Progress receives step events; it may be nil.
	Progress func(Event)
}

// Result summarizes a successful run.
type Result struct {
	Identity agentapi.Public
	OS       string
	Arch     string // GOARCH
	// Existing is set when an already initialized agent of this cluster was found.
	Existing bool
	// Warnings lists steps that could not be completed but are not fatal.
	Warnings []string
}

// ErrForeignCluster means the server already runs a kvn agent of another
// cluster. Nothing was changed on the server.
var ErrForeignCluster = errors.New("provision: server belongs to another kvn cluster")

// ErrAgentNewer means the server runs a newer kvn agent than the one to
// install: its database may not open with the older one (docs/M3.md, 7.5).
// Nothing was installed.
var ErrAgentNewer = errors.New("provision: the server runs a newer kvn agent")

type run struct {
	cfg      Config
	c        *sshx.Client
	res      Result
	sshPorts []string
	agentNew bool // agent binary or unit changed; restart needed
	// sudoUser is the non-root login user while r.c is logged in as that
	// user (before the root-access step).
	sudoUser string
	cur      step // the running step, for Progress events
}

// Run provisions the server. On error the server is left in a state from
// which Run can be repeated.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.ClusterKey == nil || len(cfg.AuthorizedKey) == 0 || cfg.HostKey == nil ||
		len(cfg.RootKey) != ed25519.PublicKeySize || cfg.AgentBinary == nil || cfg.XrayBinary == nil || cfg.Records == nil {
		return nil, errors.New("provision: incomplete config")
	}
	if cfg.VLESSPort == 0 {
		cfg.VLESSPort = 443
	}
	if cfg.Target.User == "" {
		cfg.Target.User = "root"
	}
	if _, err := authorizeKeyCmd(cfg.AuthorizedKey); err != nil {
		return nil, fmt.Errorf("provision: %w", err)
	}
	r := &run{cfg: cfg}
	defer func() {
		if r.c != nil {
			r.c.Close()
		}
	}()
	steps := []step{
		{"connect", "Connect over SSH", r.connect},
		{"root-access", "Enable root key login via sudo", r.rootAccess},
		{"os", "Check OS, architecture and ports", r.checkOS},
		{"existing", "Look for an existing installation", r.detectExisting},
		{"packages", "Update system and install packages", r.packages},
		{"auto-upgrades", "Enable unattended security upgrades", r.autoUpgrades},
		{"bbr", "Enable BBR congestion control", r.bbr},
		{"ssh-key", "Install cluster SSH key", r.sshKey},
		{"ssh-harden", "Disable SSH password login", r.sshHarden},
		{"firewall", "Configure firewall", r.firewall},
		{"fail2ban", "Configure fail2ban", r.fail2ban},
		{"xray", "Install xray-core " + version.Xray, r.installXray},
		{"agent", "Install kvn-agent", r.installAgent},
		{"units", "Install systemd units", r.units},
		{"init", "Generate node keys", r.initAgent},
		{"start", "Start services", r.start},
		{"records", "Push signed cluster records", r.pushRecords},
		{"self-check", "Self-check", r.selfCheck},
	}
	if err := r.runSteps(ctx, steps); err != nil {
		return nil, err
	}
	return &r.res, nil
}

// Upgrade replaces the agent and xray of an installed node of this
// cluster with the ones of this kvn (kvn server upgrade, docs/M3.md 7.5):
// the steps of Run that install them and check the result, with the
// parameters of the node's record, without touching the system packages,
// SSH or the firewall. It logs in as root with the cluster key (LoginKeys
// and Password, if given, are tried too), requires the node to be
// installed as cfg.NodeID, refuses an agent older than the installed one
// and restarts the agent only if something changed. Records pushes the
// admin's records to the agent once it runs, as in Run.
func Upgrade(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.ClusterKey == nil || len(cfg.AuthorizedKey) == 0 || cfg.HostKey == nil || len(cfg.RootKey) != ed25519.PublicKeySize ||
		cfg.AgentBinary == nil || cfg.XrayBinary == nil || cfg.Records == nil || cfg.NodeID == "" {
		return nil, errors.New("provision: incomplete config")
	}
	if cfg.VLESSPort == 0 {
		cfg.VLESSPort = 443
	}
	cfg.Target.User = "root"
	r := &run{cfg: cfg}
	defer func() {
		if r.c != nil {
			r.c.Close()
		}
	}()
	steps := []step{
		{"connect", "Connect over SSH", r.connect},
		{"os", "Check OS, architecture and ports", r.checkOS},
		{"existing", "Look for the installation", r.requireExisting},
		{"xray", "Install xray-core " + version.Xray, r.installXray},
		{"agent", "Install kvn-agent", r.installAgent},
		{"units", "Install systemd units", r.units},
		{"start", "Start services", r.start},
		{"records", "Push signed cluster records", r.pushRecords},
		{"self-check", "Self-check", r.selfCheck},
	}
	if err := r.runSteps(ctx, steps); err != nil {
		return nil, err
	}
	return &r.res, nil
}

// requireExisting is detectExisting for an upgrade: the node must be
// installed, in this cluster, as the expected node.
func (r *run) requireExisting(ctx context.Context) (note, error) {
	n, err := r.detectExisting(ctx)
	if errors.Is(err, errSkip) {
		return note{}, failNote(errors.New("kvn is not installed on this server; add it with \"server add\""), "existing.missing")
	}
	if err != nil {
		return n, err
	}
	if got := r.res.Identity.NodeID; got != r.cfg.NodeID {
		return note{}, failNote(fmt.Errorf("the server runs node %s, expected %s", got, r.cfg.NodeID),
			"existing.wrong_node", "node", got, "expected", r.cfg.NodeID)
	}
	return n, nil
}

// Login connects to the server as root and makes sure the cluster key is
// authorized for root: the first steps of Run, for when the server is
// already installed (root recovery). It logs in with the cluster key, or
// with the password or a login key as root or as a sudo user. Only Target,
// Password, LoginKeys, ClusterKey, AuthorizedKey, HostKey and Progress are
// used. The caller closes the returned client, which is logged in as root.
func Login(ctx context.Context, cfg Config) (*sshx.Client, error) {
	if cfg.ClusterKey == nil || len(cfg.AuthorizedKey) == 0 || cfg.HostKey == nil {
		return nil, errors.New("provision: incomplete config")
	}
	if cfg.Target.User == "" {
		cfg.Target.User = "root"
	}
	if _, err := authorizeKeyCmd(cfg.AuthorizedKey); err != nil {
		return nil, fmt.Errorf("provision: %w", err)
	}
	r := &run{cfg: cfg}
	err := r.runSteps(ctx, []step{
		{"connect", "Connect over SSH", r.connect},
		{"root-access", "Enable root key login via sudo", r.rootAccess},
		{"ssh-key", "Install cluster SSH key", r.sshKey},
	})
	if err != nil {
		if r.c != nil {
			r.c.Close()
		}
		return nil, err
	}
	return r.c, nil
}

type step struct {
	id, title string
	fn        func(context.Context) (note, error)
}

func (r *run) runSteps(ctx context.Context, steps []step) error {
	for _, s := range steps {
		r.cur = s
		r.emit(Event{Step: s.id, Title: s.title, Status: Running})
		n, err := s.fn(ctx)
		var w *warning
		switch {
		case errors.As(err, &w):
			r.res.Warnings = append(r.res.Warnings, s.id+": "+w.text)
			r.emit(w.event(s, Warning))
		case errors.Is(err, errSkip):
			r.emit(n.event(s, Skipped))
		case err != nil:
			e := Event{Step: s.id, Title: s.title, Status: Failed, Message: err.Error()}
			var ne *notedError
			if errors.As(err, &ne) {
				e.MessageID, e.MessageArgs = ne.n.id, ne.n.args
			}
			r.emit(e)
			return fmt.Errorf("%s: %w", s.id, err)
		default:
			r.emit(n.event(s, Done))
		}
	}
	return nil
}

func (r *run) emit(e Event) {
	if r.cfg.Progress != nil {
		r.cfg.Progress(e)
	}
}

// progress reports an intermediate message of the running step.
func (r *run) progress(n note) {
	r.emit(n.event(r.cur, Progress))
}

// note is a step's message: the English text (the CLI prints it) and,
// for a UI that translates it, an ID with the values in the text
// (Event.MessageID, Event.MessageArgs). The IDs are documented in
// docs/CORE-API.md, section 4 (TestCoreAPIDoc in core/kvncore checks).
type note struct {
	id   string
	args map[string]string
	text string
}

// say makes a note; kv are pairs of argument names and values.
func say(id, text string, kv ...string) note {
	n := note{id: id, text: text}
	if len(kv) > 0 {
		n.args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			n.args[kv[i]] = kv[i+1]
		}
	}
	return n
}

func (n note) event(s step, st Status) Event {
	return Event{Step: s.id, Title: s.title, Status: st, Message: n.text, MessageID: n.id, MessageArgs: n.args}
}

// warning is a non-fatal step failure.
type warning struct{ note }

func (w *warning) Error() string { return w.text }

// warn makes a warning; see say.
func warn(id, text string, kv ...string) error {
	return &warning{say(id, text, kv...)}
}

// notedError gives a step's error an ID for the UI (see note); its text
// is that of the error.
type notedError struct {
	n   note
	err error
}

func (e *notedError) Error() string { return e.err.Error() }
func (e *notedError) Unwrap() error { return e.err }

// failNote marks err with a message ID and arguments (see say).
func failNote(err error, id string, kv ...string) error {
	return &notedError{n: say(id, "", kv...), err: err}
}

var errSkip = errors.New("skip")

func (r *run) sh(ctx context.Context, cmd string) (string, error) {
	return r.c.Run(ctx, cmd, nil)
}

func (r *run) dial(ctx context.Context, user string, auth []ssh.AuthMethod) (*sshx.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t := r.cfg.Target
	t.User = user
	return sshx.Dial(ctx, t, auth, r.cfg.HostKey)
}

func (r *run) keyAuth() []ssh.AuthMethod {
	return []ssh.AuthMethod{ssh.PublicKeys(r.cfg.ClusterKey)}
}

// loginAuth is what the initial login as the given user may use: for
// root also the cluster key, then the login keys and the password.
func (r *run) loginAuth(root bool) []ssh.AuthMethod {
	keys := append([]ssh.Signer{}, r.cfg.LoginKeys...)
	if root {
		keys = append([]ssh.Signer{r.cfg.ClusterKey}, keys...)
	}
	var auth []ssh.AuthMethod
	if len(keys) > 0 {
		auth = append(auth, ssh.PublicKeys(keys...))
	}
	if r.cfg.Password != "" {
		auth = append(auth, passwordAuth(r.cfg.Password)...)
	}
	return auth
}

// keyLogin opens a separate connection authenticated by the cluster key only.
func (r *run) keyLogin(ctx context.Context) error {
	c, err := r.dial(ctx, r.cfg.Target.User, r.keyAuth())
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err = c.Run(ctx, "true", nil)
	return err
}

func (r *run) connect(ctx context.Context) (note, error) {
	user := r.cfg.Target.User
	if user == "root" {
		c, err := r.dial(ctx, "root", r.loginAuth(true))
		if sshx.IsAuthError(err) {
			return note{}, rootAuthError(err, r.cfg.Password != "", len(r.cfg.LoginKeys) > 0)
		}
		if err != nil {
			return note{}, err
		}
		r.c = c
		return say("connect.root", "connected to "+r.cfg.Target.Addr()+" as root", "address", r.cfg.Target.Addr()), nil
	}
	// A server set up before (or by hand) already lets root in with the
	// cluster key; then the user and sudo are not needed.
	c, err := r.dial(ctx, "root", r.keyAuth())
	if err == nil {
		r.c = c
		r.cfg.Target.User = "root"
		return say("connect.cluster_key", "connected to "+r.cfg.Target.Addr()+" as root with the cluster key",
			"address", r.cfg.Target.Addr()), nil
	}
	if !sshx.IsAuthError(err) {
		return note{}, err
	}
	if r.cfg.Password == "" && len(r.cfg.LoginKeys) == 0 {
		return note{}, failNote(fmt.Errorf("the cluster SSH key is not authorized for root and no password was given for %s", user),
			"connect.no_password", "user", user)
	}
	c, err = r.dial(ctx, user, r.loginAuth(false))
	if sshx.IsAuthError(err) {
		return note{}, failNote(fmt.Errorf("SSH login as %s rejected, check the user name and password or key: %w", user, err),
			"connect.rejected", "user", user)
	}
	if err != nil {
		return note{}, err
	}
	r.c, r.sudoUser = c, user
	return say("connect.user", "connected to "+r.cfg.Target.Addr()+" as "+user, "address", r.cfg.Target.Addr(), "user", user), nil
}

// rootAccess, for a non-root login, authorizes the cluster key for root via
// sudo, makes sure sshd allows root key login and reconnects as root.
func (r *run) rootAccess(ctx context.Context) (note, error) {
	if r.sudoUser == "" {
		return say("root_access.not_needed", "logged in as root"), errSkip
	}
	s := &sudo{c: r.c, user: r.sudoUser, password: r.cfg.Password}
	if err := s.check(ctx); err != nil {
		return note{}, err
	}
	cmd, err := authorizeKeyCmd(r.cfg.AuthorizedKey)
	if err != nil {
		return note{}, err
	}
	if _, err := s.run(ctx, cmd); err != nil {
		return note{}, fmt.Errorf("install cluster key for root: %w", err)
	}
	revert, err := permitRootKeyLogin(ctx, s)
	if err != nil {
		return note{}, err
	}
	c, err := r.dial(ctx, "root", r.keyAuth())
	if err != nil {
		msg, id := "root login with the cluster key fails", "root_access.root_login_failed"
		if revert != nil {
			revert()
			msg += " (sshd change reverted)"
			id = "root_access.root_login_failed_reverted"
		} else {
			msg += "; sshd may refuse root (AllowUsers, DenyUsers or Match rules, or a locked root account with UsePAM no)"
		}
		return note{}, failNote(fmt.Errorf("%s: %w", msg, err), id)
	}
	r.c.Close()
	r.c, r.sudoUser = c, ""
	r.cfg.Target.User = "root"
	if revert != nil {
		return say("root_access.enabled", "cluster key authorized for root, root key login enabled in "+rootLoginDropIn+"; continuing as root",
			"file", rootLoginDropIn), nil
	}
	return say("root_access.done", "cluster key authorized for root; continuing as root"), nil
}

func goarch(machine string) string {
	switch machine {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

func (r *run) checkOS(ctx context.Context) (note, error) {
	out, err := r.sh(ctx, `. /etc/os-release && echo "$ID|$VERSION_ID|$PRETTY_NAME" && uname -m && id -u`)
	if err != nil {
		return note{}, err
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		return note{}, fmt.Errorf("unexpected output: %q", out)
	}
	f := strings.SplitN(lines[0], "|", 3)
	if len(f) != 3 {
		return note{}, fmt.Errorf("unexpected os-release: %q", lines[0])
	}
	osID, ver, pretty := f[0], f[1], f[2]
	if err := supportedOS(osID, ver); err != nil {
		return note{}, err
	}
	arch := goarch(strings.TrimSpace(lines[1]))
	if arch == "" {
		return note{}, failNote(fmt.Errorf("unsupported architecture %q", lines[1]), "os.unsupported_arch", "arch", strings.TrimSpace(lines[1]))
	}
	if strings.TrimSpace(lines[2]) != "0" {
		return note{}, failNote(errors.New("must log in as root"), "os.not_root")
	}
	r.res.OS, r.res.Arch = pretty, arch

	// Port check: the VLESS port must be free or already ours.
	out, err = r.sh(ctx, fmt.Sprintf(`ss -Htlnp 'sport = :%d' 2>/dev/null || true`, r.cfg.VLESSPort))
	if err != nil {
		return note{}, err
	}
	if s := strings.TrimSpace(out); s != "" && !strings.Contains(s, `"xray"`) {
		return note{}, failNote(fmt.Errorf("port %d is already in use: %s", r.cfg.VLESSPort, s),
			"os.port_in_use", "port", strconv.Itoa(r.cfg.VLESSPort), "detail", s)
	}
	// SSH ports, for the firewall and fail2ban.
	out, err = r.sh(ctx, `sshd -T 2>/dev/null | awk '$1=="port"{print $2}'`)
	if err != nil {
		return note{}, err
	}
	for _, p := range strings.Fields(out) {
		if _, err := strconv.Atoi(p); err == nil {
			r.sshPorts = append(r.sshPorts, p)
		}
	}
	if len(r.sshPorts) == 0 {
		r.sshPorts = []string{"22"}
	}
	return say("os.done", fmt.Sprintf("%s, %s", pretty, arch), "os", pretty, "arch", arch), nil
}

func supportedOS(id, ver string) error {
	major, minor := 0, 0
	parts := strings.SplitN(ver, ".", 2)
	major, _ = strconv.Atoi(parts[0])
	if len(parts) == 2 {
		minor, _ = strconv.Atoi(parts[1])
	}
	switch id {
	case "debian":
		if major >= 12 {
			return nil
		}
	case "ubuntu":
		if major > 22 || (major == 22 && minor >= 4) {
			return nil
		}
	}
	return failNote(fmt.Errorf("unsupported OS %s %s (need Debian 12+ or Ubuntu 22.04+)", id, ver),
		"os.unsupported", "os", id, "version", ver)
}

func (r *run) detectExisting(ctx context.Context) (note, error) {
	out, err := r.sh(ctx, "test -x "+agentBin+" && "+agentBin+" identity")
	var ee *sshx.ExitError
	if errors.As(err, &ee) {
		// 1: binary missing; 3: not initialized.
		return say("existing.fresh", "fresh server"), errSkip
	}
	if err != nil {
		return note{}, err
	}
	var id agentapi.Public
	if err := json.Unmarshal([]byte(out), &id); err != nil {
		return note{}, fmt.Errorf("parse agent identity: %w", err)
	}
	want := string(state.KeyIDOf(r.cfg.RootKey))
	if id.ClusterID != want {
		return note{}, failNote(fmt.Errorf("%w: found cluster %s, expected %s; state left untouched",
			ErrForeignCluster, id.ClusterID, want), "existing.foreign_cluster", "found", id.ClusterID, "expected", want)
	}
	r.res.Existing = true
	r.res.Identity = id
	return say("existing.found", "found agent of this cluster, node "+id.NodeID+"; keeping its state", "node", id.NodeID), nil
}

const aptEnv = `export DEBIAN_FRONTEND=noninteractive; APT="apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold";`

// Packages are the apt packages the provisioner installs. Nothing else is
// needed on the node: xray is uploaded as a gzip-compressed binary (gzip
// and coreutils are essential packages). The integration test pre-installs
// exactly this list in its "VPS" image (test/vps/Dockerfile).
var Packages = []string{"ca-certificates", "nftables", "fail2ban", "python3-systemd", "unattended-upgrades", "iproute2"}

func (r *run) packages(ctx context.Context) (note, error) {
	cmd := aptEnv + ` $APT update`
	if !r.cfg.SkipUpgrade {
		cmd += ` && $APT upgrade`
	}
	cmd += ` && $APT install ` + strings.Join(Packages, " ")
	if _, err := r.sh(ctx, cmd); err != nil {
		return note{}, err
	}
	if r.cfg.SkipUpgrade {
		return say("packages.no_upgrade", "packages installed (upgrade skipped)"), nil
	}
	return say("packages.done", "system upgraded, packages installed"), nil
}

// writeFile uploads content to path unless it already has exactly that
// content. It reports whether the file changed.
func (r *run) writeFile(ctx context.Context, path, mode string, content []byte) (bool, error) {
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])
	out, _ := r.sh(ctx, "sha256sum "+sshx.Quote(path)+" 2>/dev/null")
	if f := strings.Fields(out); len(f) > 0 && f[0] == want {
		_, err := r.sh(ctx, "chmod "+mode+" "+sshx.Quote(path))
		return false, err
	}
	if err := r.c.Upload(ctx, path, mode, bytes.NewReader(content)); err != nil {
		return false, err
	}
	return true, nil
}

func (r *run) autoUpgrades(ctx context.Context) (note, error) {
	if _, err := r.writeFile(ctx, autoUpgrades, "0644", []byte(autoUpgradesText)); err != nil {
		return note{}, err
	}
	if _, err := r.sh(ctx, "systemctl enable --now unattended-upgrades.service"); err != nil {
		return note{}, warn("auto_upgrades.not_started", fmt.Sprintf("config written, but unattended-upgrades service did not start: %v", err),
			"error", err.Error())
	}
	return note{}, nil
}

func (r *run) bbr(ctx context.Context) (note, error) {
	if _, err := r.writeFile(ctx, sysctlFile, "0644", []byte(sysctlText)); err != nil {
		return note{}, err
	}
	_, applyErr := r.sh(ctx, "sysctl -q -p "+sysctlFile)
	out, _ := r.sh(ctx, "sysctl -n net.ipv4.tcp_congestion_control net.core.default_qdisc 2>/dev/null")
	f := strings.Fields(out)
	if len(f) == 2 && f[0] == "bbr" && f[1] == "fq" {
		return say("bbr.done", "bbr + fq active"), nil
	}
	msg := fmt.Sprintf("config written to %s but not active (now: %s)", sysctlFile, strings.Join(f, " "))
	if applyErr != nil {
		msg += "; sysctl: " + firstLine(applyErr.Error())
	}
	return note{}, warn("bbr.inactive", msg+"; this is expected in containers", "file", sysctlFile, "now", strings.Join(f, " "))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (r *run) sshKey(ctx context.Context) (note, error) {
	cmd, err := authorizeKeyCmd(r.cfg.AuthorizedKey)
	if err != nil {
		return note{}, err
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return note{}, err
	}
	// Prove key login works before passwords are disabled.
	if err := r.keyLogin(ctx); err != nil {
		return note{}, failNote(fmt.Errorf("cluster key login does not work, refusing to continue: %w", err), "ssh_key.login_failed")
	}
	return say("ssh_key.done", "key login verified"), nil
}

func (r *run) sshHarden(ctx context.Context) (note, error) {
	if _, err := r.sh(ctx, sshdIncludeCmd); err != nil {
		return note{}, err
	}
	if err := r.keyLogin(ctx); err != nil {
		return note{}, failNote(fmt.Errorf("cluster key login does not work, not disabling passwords: %w", err), "ssh_harden.key_login_failed")
	}
	changed, err := r.writeFile(ctx, sshdDropIn, "0644", []byte(sshdHardening))
	if err != nil {
		return note{}, err
	}
	revert := func(cause error) error {
		r.sh(ctx, "rm -f "+sshdDropIn+"; "+sshdReloadCmd+" || true")
		return failNote(fmt.Errorf("reverted SSH hardening: %w", cause), "ssh_harden.reverted")
	}
	if _, err := r.sh(ctx, "sshd -t"); err != nil {
		return note{}, revert(err)
	}
	if changed {
		if _, err := r.sh(ctx, sshdReloadCmd); err != nil {
			return note{}, revert(err)
		}
	}
	out, err := r.sh(ctx, "sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '")
	if err != nil {
		return note{}, revert(err)
	}
	eff := strings.ToLower(out)
	if !strings.Contains(eff, "passwordauthentication no") || !strings.Contains(eff, "kbdinteractiveauthentication no") {
		return note{}, revert(fmt.Errorf("effective sshd config still allows passwords: %s", strings.TrimSpace(out)))
	}
	if err := r.keyLogin(ctx); err != nil {
		return note{}, revert(fmt.Errorf("key login failed after hardening: %w", err))
	}
	return say("ssh_harden.done", "password login disabled, key login verified"), nil
}

func (r *run) firewall(ctx context.Context) (note, error) {
	if _, err := r.sh(ctx, "mkdir -p "+etcDir); err != nil {
		return note{}, err
	}
	if _, err := r.writeFile(ctx, firewallFile, "0644", []byte(firewallText(r.sshPorts, r.cfg.VLESSPort))); err != nil {
		return note{}, err
	}
	if _, err := r.writeFile(ctx, "/etc/systemd/system/"+firewallUnit, "0644", []byte(firewallUnitText)); err != nil {
		return note{}, err
	}
	var notes []string
	ufw, ufwErr := "", ""
	// ufw, if active, would drop the VLESS port on its own.
	if out, _ := r.sh(ctx, "command -v ufw >/dev/null && ufw status 2>/dev/null | head -1"); strings.Contains(out, "Status: active") {
		if _, err := r.sh(ctx, fmt.Sprintf("ufw allow %d/tcp", r.cfg.VLESSPort)); err != nil {
			ufw, ufwErr = "failed", firstLine(err.Error())
			notes = append(notes, "ufw allow failed: "+ufwErr)
		} else {
			ufw = "opened"
			notes = append(notes, "opened port in ufw")
		}
	}
	if _, err := r.sh(ctx, "systemctl daemon-reload && nft -c -f "+firewallFile); err != nil {
		return note{}, warn("firewall.no_nftables", "nftables unavailable, firewall not active: "+firstLine(err.Error()),
			"error", firstLine(err.Error()))
	}
	if _, err := r.sh(ctx, "nft -f "+firewallFile); err != nil {
		return note{}, warn("firewall.load_failed", "could not load nftables rules: "+firstLine(err.Error()),
			"error", firstLine(err.Error()))
	}
	// The current session survives (established traffic is accepted);
	// prove a new one works too, or roll back.
	if err := r.keyLogin(ctx); err != nil {
		r.sh(ctx, "nft delete table inet kvn")
		return note{}, failNote(fmt.Errorf("new SSH connections fail with the firewall on, rolled back: %w", err), "firewall.rolled_back")
	}
	if _, err := r.sh(ctx, "systemctl enable --now "+firewallUnit); err != nil {
		return note{}, warn("firewall.not_enabled", fmt.Sprintf("rules loaded but %s not enabled: %s", firewallUnit, firstLine(err.Error())),
			"unit", firewallUnit, "error", firstLine(err.Error()))
	}
	ports := fmt.Sprintf("%s,%d", strings.Join(r.sshPorts, ","), r.cfg.VLESSPort)
	notes = append([]string{"allowing tcp " + ports}, notes...)
	text := strings.Join(notes, "; ")
	switch ufw {
	case "opened":
		return say("firewall.done_ufw", text, "ports", ports), nil
	case "failed":
		return say("firewall.done_ufw_failed", text, "ports", ports, "error", ufwErr), nil
	}
	return say("firewall.done", text, "ports", ports), nil
}

func (r *run) fail2ban(ctx context.Context) (note, error) {
	changed, err := r.writeFile(ctx, fail2banLocal, "0644", []byte(fail2banText(r.sshPorts)))
	if err != nil {
		return note{}, err
	}
	cmd := "systemctl enable fail2ban.service && "
	if changed {
		cmd += "systemctl restart fail2ban.service"
	} else {
		cmd += "systemctl start fail2ban.service"
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return note{}, warn("fail2ban.not_started", "fail2ban did not start: "+firstLine(err.Error()), "error", firstLine(err.Error()))
	}
	// The socket may take a moment to appear.
	var lastErr error
	for range 10 {
		if _, lastErr = r.sh(ctx, "fail2ban-client status sshd >/dev/null"); lastErr == nil {
			return say("fail2ban.done", "sshd jail active"), nil
		}
		time.Sleep(time.Second)
	}
	return note{}, warn("fail2ban.jail_inactive", "fail2ban sshd jail not active: "+firstLine(lastErr.Error()),
		"error", firstLine(lastErr.Error()))
}

func (r *run) installXray(ctx context.Context) (note, error) {
	asset, ok := version.XrayAssets[r.res.Arch]
	if !ok || asset.BinarySHA256 == "" {
		return note{}, failNote(fmt.Errorf("no xray build for %s", r.res.Arch), "xray.no_build", "arch", r.res.Arch)
	}
	n, changed, err := installXray(ctx, r.c, r.res.Arch, asset, r.cfg.XrayBinary, r.progress)
	if changed {
		// The agent restarts xray once when it starts, so a new xray
		// binary takes effect.
		r.agentNew = true
	}
	return n, err
}

// installXray makes xrayBin on the node exactly the pinned binary of
// asset. The binary comes from get on the admin side, is checked there,
// uploaded gzip-compressed over SSH (about the size of the release zip;
// the node needs neither curl nor unzip, and never contacts GitHub) and
// checked again on the node before it replaces the installed one. It
// reports whether the binary was replaced; errSkip means it was already
// installed.
func installXray(ctx context.Context, c runner, arch string, asset version.XrayAsset,
	get func(context.Context, string, func(string)) ([]byte, error), progress func(note)) (note, bool, error) {
	want := asset.BinarySHA256
	if out, _ := c.Run(ctx, "sha256sum "+xrayBin+" 2>/dev/null", nil); strings.HasPrefix(out, want+" ") {
		return say("xray.installed", "xray "+version.Xray+" already installed (sha256 verified)", "version", version.Xray), false, errSkip
	}
	// Where the archive comes from (the app's bundle, a cache, a
	// download), in xraydist's words; the UI shows its own text.
	bin, err := get(ctx, arch, func(msg string) { progress(say("xray.obtain", msg)) })
	if err != nil {
		return note{}, false, failNote(fmt.Errorf("obtain xray %s for linux/%s on this machine: %w", version.Xray, arch, err),
			"xray.unavailable", "version", version.Xray, "arch", arch)
	}
	sum := sha256.Sum256(bin)
	if got := hex.EncodeToString(sum[:]); got != want {
		return note{}, false, failNote(fmt.Errorf("xray binary for linux/%s has SHA-256 %s, expected %s (pinned for xray %s); not uploaded",
			arch, got, want, version.Xray), "xray.checksum", "version", version.Xray, "arch", arch)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(bin); err != nil {
		return note{}, false, err
	}
	if err := zw.Close(); err != nil {
		return note{}, false, err
	}
	size := gz.Len()
	progress(say("xray.uploading", fmt.Sprintf("uploading xray (%.1f MB compressed)", float64(size)/1e6), "bytes", strconv.Itoa(size)))
	tmp := xrayBin + ".new"
	cmd := fmt.Sprintf(`set -e
id -u %[1]s >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin %[1]s
mkdir -p %[2]s
umask 022
rm -f %[3]s
gzip -dc > %[3]s
sum=$(sha256sum %[3]s | cut -d' ' -f1)
if [ "$sum" != %[4]s ]; then rm -f %[3]s; echo "uploaded xray has SHA-256 $sum, expected %[4]s" >&2; exit 1; fi
chmod 0755 %[3]s
mv -f %[3]s %[5]s
%[5]s version | head -1`, xrayUser, libDir, tmp, want, xrayBin)
	out, err := c.Run(ctx, cmd, &gz)
	if err != nil {
		return note{}, false, err
	}
	return say("xray.done", fmt.Sprintf("uploaded %.1f MB, sha256 verified on the node; %s", float64(size)/1e6, strings.TrimSpace(out)),
		"bytes", strconv.Itoa(size), "version", strings.TrimSpace(out)), true, nil
}

func (r *run) installAgent(ctx context.Context) (note, error) {
	bin, err := r.cfg.AgentBinary(r.res.Arch)
	if err != nil {
		return note{}, err
	}
	sum := sha256.Sum256(bin)
	want := hex.EncodeToString(sum[:])
	if out, _ := r.sh(ctx, "sha256sum "+agentBin+" 2>/dev/null"); strings.HasPrefix(out, want+" ") {
		return say("agent.up_to_date", "already up to date"), errSkip
	}
	// Never an older agent over a newer one: the database of a newer
	// agent may not open with it (docs/M3.md, 7.5).
	newVer := r.cfg.AgentVersion
	if newVer == "" {
		newVer = version.Version
	}
	if out, err := r.sh(ctx, "test -x "+agentBin+" && "+agentBin+" version"); err == nil {
		cur := strings.TrimSpace(out)
		if c, ok := version.Compare(cur, newVer); ok && c > 0 {
			return note{}, failNote(fmt.Errorf("%w (%s) than this one (%s); use a newer kvn", ErrAgentNewer, cur, newVer),
				"agent.newer", "installed", cur, "new", newVer)
		}
	}
	if _, err := r.sh(ctx, "mkdir -p "+libDir); err != nil {
		return note{}, err
	}
	tmp := agentBin + ".new"
	if err := r.c.Upload(ctx, tmp, "0755", bytes.NewReader(bin)); err != nil {
		return note{}, err
	}
	out, err := r.sh(ctx, "sha256sum "+tmp)
	if err != nil {
		return note{}, err
	}
	if !strings.HasPrefix(out, want+" ") {
		r.sh(ctx, "rm -f "+tmp)
		return note{}, failNote(errors.New("uploaded agent checksum mismatch"), "agent.checksum")
	}
	if _, err := r.sh(ctx, "mv -f "+tmp+" "+agentBin); err != nil {
		return note{}, err
	}
	r.agentNew = true
	return say("agent.done", "sha256 "+want[:16]+"…", "sha256", want[:16]), nil
}

func (r *run) units(ctx context.Context) (note, error) {
	if _, err := r.sh(ctx, fmt.Sprintf(
		"set -e; id -u %[1]s >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin %[1]s; "+
			"mkdir -p %[2]s %[3]s; chown root:%[1]s %[2]s; chmod 0750 %[2]s; chmod 0700 %[3]s",
		xrayUser, etcDir, dataDir)); err != nil {
		return note{}, err
	}
	c1, err := r.writeFile(ctx, "/etc/systemd/system/"+xrayUnit, "0644", []byte(xrayUnitText))
	if err != nil {
		return note{}, err
	}
	c2, err := r.writeFile(ctx, "/etc/systemd/system/"+agentUnit, "0644", []byte(agentUnitText))
	if err != nil {
		return note{}, err
	}
	if c2 {
		r.agentNew = true
	}
	if _, err := r.sh(ctx, "systemctl daemon-reload && systemctl enable "+xrayUnit+" "+agentUnit); err != nil {
		return note{}, err
	}
	if !c1 && !c2 {
		return say("units.unchanged", "unchanged"), nil
	}
	return note{}, nil
}

func (r *run) initAgent(ctx context.Context) (note, error) {
	root := base64.StdEncoding.EncodeToString(r.cfg.RootKey)
	out, err := r.sh(ctx, agentBin+" init --data "+dataDir+" --root-key "+root)
	var ee *sshx.ExitError
	if errors.As(err, &ee) && ee.Status == 4 {
		return note{}, failNote(fmt.Errorf("%w: %s", ErrForeignCluster, strings.TrimSpace(ee.Stderr)), "init.foreign_cluster")
	}
	if err != nil {
		return note{}, err
	}
	var id agentapi.Public
	if err := json.Unmarshal([]byte(out), &id); err != nil {
		return note{}, fmt.Errorf("parse agent identity: %w", err)
	}
	r.res.Identity = id
	return say("init.done", "node "+id.NodeID, "node", id.NodeID), nil
}

func (r *run) start(ctx context.Context) (note, error) {
	cmd := "systemctl start " + agentUnit
	if r.agentNew {
		cmd = "systemctl restart " + agentUnit
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return note{}, err
	}
	return note{}, nil
}

// agentClient returns an API client tunnelled through the SSH connection.
func (r *run) agentClient() *agentapi.Client {
	return agentapi.NewClient(agentapi.DefaultAddr, r.c.DialContext)
}

func (r *run) pushRecords(ctx context.Context) (note, error) {
	cl := r.agentClient()
	var info *agentapi.Info
	var err error
	deadline := time.Now().Add(60 * time.Second)
	for {
		info, err = cl.Info(ctx)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := r.sh(ctx, "journalctl -u "+agentUnit+" -n 20 --no-pager 2>/dev/null")
			return note{}, failNote(fmt.Errorf("agent API not reachable: %w\n%s", err, logs), "records.unreachable")
		}
		time.Sleep(time.Second)
	}
	if info.NodeID != r.res.Identity.NodeID {
		return note{}, failNote(fmt.Errorf("agent reports node %s, expected %s", info.NodeID, r.res.Identity.NodeID),
			"records.wrong_node", "node", info.NodeID, "expected", r.res.Identity.NodeID)
	}
	recs, err := r.cfg.Records(r.res.Identity)
	if err != nil {
		return note{}, err
	}
	resp, err := cl.Apply(ctx, agentapi.ApplyRequest{Records: recs})
	if err != nil {
		return note{}, err
	}
	if len(resp.Rejected) > 0 {
		return note{}, failNote(fmt.Errorf("agent rejected records: %+v", resp.Rejected), "records.rejected")
	}
	return say("records.done", fmt.Sprintf("%d sent, %d new", len(recs), resp.Applied),
		"sent", strconv.Itoa(len(recs)), "new", strconv.Itoa(resp.Applied)), nil
}

func (r *run) selfCheck(ctx context.Context) (note, error) {
	cl := r.agentClient()
	var h *agentapi.Health
	var err error
	deadline := time.Now().Add(60 * time.Second)
	for {
		h, err = cl.Health(ctx)
		if err == nil && h.XrayRunning && h.LastError == "" {
			break
		}
		if time.Now().After(deadline) {
			if err != nil {
				return note{}, err
			}
			return note{}, failNote(fmt.Errorf("xray not healthy: running=%v error=%q", h.XrayRunning, h.LastError),
				"self_check.unhealthy", "error", h.LastError)
		}
		time.Sleep(time.Second)
	}
	out, err := r.sh(ctx, fmt.Sprintf(`ss -Htln 'sport = :%d'`, r.cfg.VLESSPort))
	if err != nil || strings.TrimSpace(out) == "" {
		return note{}, failNote(fmt.Errorf("nothing listens on port %d", r.cfg.VLESSPort), "self_check.not_listening",
			"port", strconv.Itoa(r.cfg.VLESSPort))
	}
	msg := fmt.Sprintf("agent %s, xray %s, port %d listening", h.AgentVersion, h.XrayVersion, r.cfg.VLESSPort)
	args := []string{"agent", h.AgentVersion, "xray", h.XrayVersion, "port", strconv.Itoa(r.cfg.VLESSPort)}
	// From the admin's side: an unauthenticated TLS handshake must reach
	// the Reality camouflage target. Failure may be the admin's network,
	// so it is only a warning.
	if r.cfg.SNI != "" {
		addr := net.JoinHostPort(r.cfg.Target.Host, strconv.Itoa(r.cfg.VLESSPort))
		d := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: r.cfg.SNI})
		if err != nil {
			return note{}, warn("self_check.tls_failed", fmt.Sprintf("%s; TLS check to %s failed: %v", msg, addr, err),
				append(args, "address", addr, "error", err.Error())...)
		}
		conn.Close()
		return say("self_check.done_tls", msg+", TLS camouflage ok", args...), nil
	}
	return say("self_check.done", msg, args...), nil
}
