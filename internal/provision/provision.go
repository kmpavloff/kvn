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
	fn        func(context.Context) (string, error)
}

func (r *run) runSteps(ctx context.Context, steps []step) error {
	for _, s := range steps {
		r.cur = s
		r.emit(Event{Step: s.id, Title: s.title, Status: Running})
		msg, err := s.fn(ctx)
		var w *warning
		switch {
		case errors.As(err, &w):
			r.res.Warnings = append(r.res.Warnings, s.id+": "+w.msg)
			r.emit(Event{Step: s.id, Title: s.title, Status: Warning, Message: w.msg})
		case errors.Is(err, errSkip):
			r.emit(Event{Step: s.id, Title: s.title, Status: Skipped, Message: msg})
		case err != nil:
			r.emit(Event{Step: s.id, Title: s.title, Status: Failed, Message: err.Error()})
			return fmt.Errorf("%s: %w", s.id, err)
		default:
			r.emit(Event{Step: s.id, Title: s.title, Status: Done, Message: msg})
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
func (r *run) progress(msg string) {
	r.emit(Event{Step: r.cur.id, Title: r.cur.title, Status: Progress, Message: msg})
}

// warning is a non-fatal step failure.
type warning struct{ msg string }

func (w *warning) Error() string { return w.msg }
func warnf(format string, a ...any) error {
	return &warning{fmt.Sprintf(format, a...)}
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

func (r *run) connect(ctx context.Context) (string, error) {
	user := r.cfg.Target.User
	if user == "root" {
		c, err := r.dial(ctx, "root", r.loginAuth(true))
		if sshx.IsAuthError(err) {
			return "", rootAuthError(err, r.cfg.Password != "", len(r.cfg.LoginKeys) > 0)
		}
		if err != nil {
			return "", err
		}
		r.c = c
		return "connected to " + r.cfg.Target.Addr() + " as root", nil
	}
	// A server set up before (or by hand) already lets root in with the
	// cluster key; then the user and sudo are not needed.
	c, err := r.dial(ctx, "root", r.keyAuth())
	if err == nil {
		r.c = c
		r.cfg.Target.User = "root"
		return "connected to " + r.cfg.Target.Addr() + " as root with the cluster key", nil
	}
	if !sshx.IsAuthError(err) {
		return "", err
	}
	if r.cfg.Password == "" && len(r.cfg.LoginKeys) == 0 {
		return "", fmt.Errorf("the cluster SSH key is not authorized for root and no password was given for %s", user)
	}
	c, err = r.dial(ctx, user, r.loginAuth(false))
	if sshx.IsAuthError(err) {
		return "", fmt.Errorf("SSH login as %s rejected, check the user name and password or key: %w", user, err)
	}
	if err != nil {
		return "", err
	}
	r.c, r.sudoUser = c, user
	return "connected to " + r.cfg.Target.Addr() + " as " + user, nil
}

// rootAccess, for a non-root login, authorizes the cluster key for root via
// sudo, makes sure sshd allows root key login and reconnects as root.
func (r *run) rootAccess(ctx context.Context) (string, error) {
	if r.sudoUser == "" {
		return "logged in as root", errSkip
	}
	s := &sudo{c: r.c, user: r.sudoUser, password: r.cfg.Password}
	if err := s.check(ctx); err != nil {
		return "", err
	}
	cmd, err := authorizeKeyCmd(r.cfg.AuthorizedKey)
	if err != nil {
		return "", err
	}
	if _, err := s.run(ctx, cmd); err != nil {
		return "", fmt.Errorf("install cluster key for root: %w", err)
	}
	revert, err := permitRootKeyLogin(ctx, s)
	if err != nil {
		return "", err
	}
	c, err := r.dial(ctx, "root", r.keyAuth())
	if err != nil {
		msg := "root login with the cluster key fails"
		if revert != nil {
			revert()
			msg += " (sshd change reverted)"
		} else {
			msg += "; sshd may refuse root (AllowUsers, DenyUsers or Match rules, or a locked root account with UsePAM no)"
		}
		return "", fmt.Errorf("%s: %w", msg, err)
	}
	r.c.Close()
	r.c, r.sudoUser = c, ""
	r.cfg.Target.User = "root"
	msg := "cluster key authorized for root"
	if revert != nil {
		msg += ", root key login enabled in " + rootLoginDropIn
	}
	return msg + "; continuing as root", nil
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

func (r *run) checkOS(ctx context.Context) (string, error) {
	out, err := r.sh(ctx, `. /etc/os-release && echo "$ID|$VERSION_ID|$PRETTY_NAME" && uname -m && id -u`)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		return "", fmt.Errorf("unexpected output: %q", out)
	}
	f := strings.SplitN(lines[0], "|", 3)
	if len(f) != 3 {
		return "", fmt.Errorf("unexpected os-release: %q", lines[0])
	}
	osID, ver, pretty := f[0], f[1], f[2]
	if err := supportedOS(osID, ver); err != nil {
		return "", err
	}
	arch := goarch(strings.TrimSpace(lines[1]))
	if arch == "" {
		return "", fmt.Errorf("unsupported architecture %q", lines[1])
	}
	if strings.TrimSpace(lines[2]) != "0" {
		return "", errors.New("must log in as root")
	}
	r.res.OS, r.res.Arch = pretty, arch

	// Port check: the VLESS port must be free or already ours.
	out, err = r.sh(ctx, fmt.Sprintf(`ss -Htlnp 'sport = :%d' 2>/dev/null || true`, r.cfg.VLESSPort))
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(out); s != "" && !strings.Contains(s, `"xray"`) {
		return "", fmt.Errorf("port %d is already in use: %s", r.cfg.VLESSPort, s)
	}
	// SSH ports, for the firewall and fail2ban.
	out, err = r.sh(ctx, `sshd -T 2>/dev/null | awk '$1=="port"{print $2}'`)
	if err != nil {
		return "", err
	}
	for _, p := range strings.Fields(out) {
		if _, err := strconv.Atoi(p); err == nil {
			r.sshPorts = append(r.sshPorts, p)
		}
	}
	if len(r.sshPorts) == 0 {
		r.sshPorts = []string{"22"}
	}
	return fmt.Sprintf("%s, %s", pretty, arch), nil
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
	return fmt.Errorf("unsupported OS %s %s (need Debian 12+ or Ubuntu 22.04+)", id, ver)
}

func (r *run) detectExisting(ctx context.Context) (string, error) {
	out, err := r.sh(ctx, "test -x "+agentBin+" && "+agentBin+" identity")
	var ee *sshx.ExitError
	if errors.As(err, &ee) {
		// 1: binary missing; 3: not initialized.
		return "fresh server", errSkip
	}
	if err != nil {
		return "", err
	}
	var id agentapi.Public
	if err := json.Unmarshal([]byte(out), &id); err != nil {
		return "", fmt.Errorf("parse agent identity: %w", err)
	}
	want := string(state.KeyIDOf(r.cfg.RootKey))
	if id.ClusterID != want {
		return "", fmt.Errorf("%w: found cluster %s, expected %s; state left untouched",
			ErrForeignCluster, id.ClusterID, want)
	}
	r.res.Existing = true
	r.res.Identity = id
	return "found agent of this cluster, node " + id.NodeID + "; keeping its state", nil
}

const aptEnv = `export DEBIAN_FRONTEND=noninteractive; APT="apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold";`

// Packages are the apt packages the provisioner installs. Nothing else is
// needed on the node: xray is uploaded as a gzip-compressed binary (gzip
// and coreutils are essential packages). The integration test pre-installs
// exactly this list in its "VPS" image (test/vps/Dockerfile).
var Packages = []string{"ca-certificates", "nftables", "fail2ban", "python3-systemd", "unattended-upgrades", "iproute2"}

func (r *run) packages(ctx context.Context) (string, error) {
	cmd := aptEnv + ` $APT update`
	if !r.cfg.SkipUpgrade {
		cmd += ` && $APT upgrade`
	}
	cmd += ` && $APT install ` + strings.Join(Packages, " ")
	if _, err := r.sh(ctx, cmd); err != nil {
		return "", err
	}
	if r.cfg.SkipUpgrade {
		return "packages installed (upgrade skipped)", nil
	}
	return "system upgraded, packages installed", nil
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

func (r *run) autoUpgrades(ctx context.Context) (string, error) {
	if _, err := r.writeFile(ctx, autoUpgrades, "0644", []byte(autoUpgradesText)); err != nil {
		return "", err
	}
	if _, err := r.sh(ctx, "systemctl enable --now unattended-upgrades.service"); err != nil {
		return "", warnf("config written, but unattended-upgrades service did not start: %v", err)
	}
	return "", nil
}

func (r *run) bbr(ctx context.Context) (string, error) {
	if _, err := r.writeFile(ctx, sysctlFile, "0644", []byte(sysctlText)); err != nil {
		return "", err
	}
	_, applyErr := r.sh(ctx, "sysctl -q -p "+sysctlFile)
	out, _ := r.sh(ctx, "sysctl -n net.ipv4.tcp_congestion_control net.core.default_qdisc 2>/dev/null")
	f := strings.Fields(out)
	if len(f) == 2 && f[0] == "bbr" && f[1] == "fq" {
		return "bbr + fq active", nil
	}
	msg := fmt.Sprintf("config written to %s but not active (now: %s)", sysctlFile, strings.Join(f, " "))
	if applyErr != nil {
		msg += "; sysctl: " + firstLine(applyErr.Error())
	}
	return "", warnf("%s; this is expected in containers", msg)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (r *run) sshKey(ctx context.Context) (string, error) {
	cmd, err := authorizeKeyCmd(r.cfg.AuthorizedKey)
	if err != nil {
		return "", err
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return "", err
	}
	// Prove key login works before passwords are disabled.
	if err := r.keyLogin(ctx); err != nil {
		return "", fmt.Errorf("cluster key login does not work, refusing to continue: %w", err)
	}
	return "key login verified", nil
}

func (r *run) sshHarden(ctx context.Context) (string, error) {
	if _, err := r.sh(ctx, sshdIncludeCmd); err != nil {
		return "", err
	}
	if err := r.keyLogin(ctx); err != nil {
		return "", fmt.Errorf("cluster key login does not work, not disabling passwords: %w", err)
	}
	changed, err := r.writeFile(ctx, sshdDropIn, "0644", []byte(sshdHardening))
	if err != nil {
		return "", err
	}
	revert := func(cause error) error {
		r.sh(ctx, "rm -f "+sshdDropIn+"; "+sshdReloadCmd+" || true")
		return fmt.Errorf("reverted SSH hardening: %w", cause)
	}
	if _, err := r.sh(ctx, "sshd -t"); err != nil {
		return "", revert(err)
	}
	if changed {
		if _, err := r.sh(ctx, sshdReloadCmd); err != nil {
			return "", revert(err)
		}
	}
	out, err := r.sh(ctx, "sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '")
	if err != nil {
		return "", revert(err)
	}
	eff := strings.ToLower(out)
	if !strings.Contains(eff, "passwordauthentication no") || !strings.Contains(eff, "kbdinteractiveauthentication no") {
		return "", revert(fmt.Errorf("effective sshd config still allows passwords: %s", strings.TrimSpace(out)))
	}
	if err := r.keyLogin(ctx); err != nil {
		return "", revert(fmt.Errorf("key login failed after hardening: %w", err))
	}
	return "password login disabled, key login verified", nil
}

func (r *run) firewall(ctx context.Context) (string, error) {
	if _, err := r.sh(ctx, "mkdir -p "+etcDir); err != nil {
		return "", err
	}
	if _, err := r.writeFile(ctx, firewallFile, "0644", []byte(firewallText(r.sshPorts, r.cfg.VLESSPort))); err != nil {
		return "", err
	}
	if _, err := r.writeFile(ctx, "/etc/systemd/system/"+firewallUnit, "0644", []byte(firewallUnitText)); err != nil {
		return "", err
	}
	var notes []string
	// ufw, if active, would drop the VLESS port on its own.
	if out, _ := r.sh(ctx, "command -v ufw >/dev/null && ufw status 2>/dev/null | head -1"); strings.Contains(out, "Status: active") {
		if _, err := r.sh(ctx, fmt.Sprintf("ufw allow %d/tcp", r.cfg.VLESSPort)); err != nil {
			notes = append(notes, "ufw allow failed: "+firstLine(err.Error()))
		} else {
			notes = append(notes, "opened port in ufw")
		}
	}
	if _, err := r.sh(ctx, "systemctl daemon-reload && nft -c -f "+firewallFile); err != nil {
		return "", warnf("nftables unavailable, firewall not active: %s", firstLine(err.Error()))
	}
	if _, err := r.sh(ctx, "nft -f "+firewallFile); err != nil {
		return "", warnf("could not load nftables rules: %s", firstLine(err.Error()))
	}
	// The current session survives (established traffic is accepted);
	// prove a new one works too, or roll back.
	if err := r.keyLogin(ctx); err != nil {
		r.sh(ctx, "nft delete table inet kvn")
		return "", fmt.Errorf("new SSH connections fail with the firewall on, rolled back: %w", err)
	}
	if _, err := r.sh(ctx, "systemctl enable --now "+firewallUnit); err != nil {
		return "", warnf("rules loaded but %s not enabled: %s", firewallUnit, firstLine(err.Error()))
	}
	notes = append([]string{fmt.Sprintf("allowing tcp %s,%d", strings.Join(r.sshPorts, ","), r.cfg.VLESSPort)}, notes...)
	return strings.Join(notes, "; "), nil
}

func (r *run) fail2ban(ctx context.Context) (string, error) {
	changed, err := r.writeFile(ctx, fail2banLocal, "0644", []byte(fail2banText(r.sshPorts)))
	if err != nil {
		return "", err
	}
	cmd := "systemctl enable fail2ban.service && "
	if changed {
		cmd += "systemctl restart fail2ban.service"
	} else {
		cmd += "systemctl start fail2ban.service"
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return "", warnf("fail2ban did not start: %s", firstLine(err.Error()))
	}
	// The socket may take a moment to appear.
	var lastErr error
	for range 10 {
		if _, lastErr = r.sh(ctx, "fail2ban-client status sshd >/dev/null"); lastErr == nil {
			return "sshd jail active", nil
		}
		time.Sleep(time.Second)
	}
	return "", warnf("fail2ban sshd jail not active: %s", firstLine(lastErr.Error()))
}

func (r *run) installXray(ctx context.Context) (string, error) {
	asset, ok := version.XrayAssets[r.res.Arch]
	if !ok || asset.BinarySHA256 == "" {
		return "", fmt.Errorf("no xray build for %s", r.res.Arch)
	}
	msg, changed, err := installXray(ctx, r.c, r.res.Arch, asset, r.cfg.XrayBinary, r.progress)
	if changed {
		// The agent restarts xray once when it starts, so a new xray
		// binary takes effect.
		r.agentNew = true
	}
	return msg, err
}

// installXray makes xrayBin on the node exactly the pinned binary of
// asset. The binary comes from get on the admin side, is checked there,
// uploaded gzip-compressed over SSH (about the size of the release zip;
// the node needs neither curl nor unzip, and never contacts GitHub) and
// checked again on the node before it replaces the installed one. It
// reports whether the binary was replaced; errSkip means it was already
// installed.
func installXray(ctx context.Context, c runner, arch string, asset version.XrayAsset,
	get func(context.Context, string, func(string)) ([]byte, error), progress func(string)) (string, bool, error) {
	want := asset.BinarySHA256
	if out, _ := c.Run(ctx, "sha256sum "+xrayBin+" 2>/dev/null", nil); strings.HasPrefix(out, want+" ") {
		return "xray " + version.Xray + " already installed (sha256 verified)", false, errSkip
	}
	bin, err := get(ctx, arch, progress)
	if err != nil {
		return "", false, fmt.Errorf("obtain xray %s for linux/%s on this machine: %w", version.Xray, arch, err)
	}
	sum := sha256.Sum256(bin)
	if got := hex.EncodeToString(sum[:]); got != want {
		return "", false, fmt.Errorf("xray binary for linux/%s has SHA-256 %s, expected %s (pinned for xray %s); not uploaded",
			arch, got, want, version.Xray)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(bin); err != nil {
		return "", false, err
	}
	if err := zw.Close(); err != nil {
		return "", false, err
	}
	size := gz.Len()
	progress(fmt.Sprintf("uploading xray (%.1f MB compressed)", float64(size)/1e6))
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
		return "", false, err
	}
	return fmt.Sprintf("uploaded %.1f MB, sha256 verified on the node; %s", float64(size)/1e6, strings.TrimSpace(out)), true, nil
}

func (r *run) installAgent(ctx context.Context) (string, error) {
	bin, err := r.cfg.AgentBinary(r.res.Arch)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bin)
	want := hex.EncodeToString(sum[:])
	if out, _ := r.sh(ctx, "sha256sum "+agentBin+" 2>/dev/null"); strings.HasPrefix(out, want+" ") {
		return "already up to date", errSkip
	}
	if _, err := r.sh(ctx, "mkdir -p "+libDir); err != nil {
		return "", err
	}
	tmp := agentBin + ".new"
	if err := r.c.Upload(ctx, tmp, "0755", bytes.NewReader(bin)); err != nil {
		return "", err
	}
	out, err := r.sh(ctx, "sha256sum "+tmp)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(out, want+" ") {
		r.sh(ctx, "rm -f "+tmp)
		return "", errors.New("uploaded agent checksum mismatch")
	}
	if _, err := r.sh(ctx, "mv -f "+tmp+" "+agentBin); err != nil {
		return "", err
	}
	r.agentNew = true
	return "sha256 " + want[:16] + "…", nil
}

func (r *run) units(ctx context.Context) (string, error) {
	if _, err := r.sh(ctx, fmt.Sprintf(
		"set -e; id -u %[1]s >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin %[1]s; "+
			"mkdir -p %[2]s %[3]s; chown root:%[1]s %[2]s; chmod 0750 %[2]s; chmod 0700 %[3]s",
		xrayUser, etcDir, dataDir)); err != nil {
		return "", err
	}
	c1, err := r.writeFile(ctx, "/etc/systemd/system/"+xrayUnit, "0644", []byte(xrayUnitText))
	if err != nil {
		return "", err
	}
	c2, err := r.writeFile(ctx, "/etc/systemd/system/"+agentUnit, "0644", []byte(agentUnitText))
	if err != nil {
		return "", err
	}
	if c2 {
		r.agentNew = true
	}
	if _, err := r.sh(ctx, "systemctl daemon-reload && systemctl enable "+xrayUnit+" "+agentUnit); err != nil {
		return "", err
	}
	if !c1 && !c2 {
		return "unchanged", nil
	}
	return "", nil
}

func (r *run) initAgent(ctx context.Context) (string, error) {
	root := base64.StdEncoding.EncodeToString(r.cfg.RootKey)
	out, err := r.sh(ctx, agentBin+" init --data "+dataDir+" --root-key "+root)
	var ee *sshx.ExitError
	if errors.As(err, &ee) && ee.Status == 4 {
		return "", fmt.Errorf("%w: %s", ErrForeignCluster, strings.TrimSpace(ee.Stderr))
	}
	if err != nil {
		return "", err
	}
	var id agentapi.Public
	if err := json.Unmarshal([]byte(out), &id); err != nil {
		return "", fmt.Errorf("parse agent identity: %w", err)
	}
	r.res.Identity = id
	return "node " + id.NodeID, nil
}

func (r *run) start(ctx context.Context) (string, error) {
	cmd := "systemctl start " + agentUnit
	if r.agentNew {
		cmd = "systemctl restart " + agentUnit
	}
	if _, err := r.sh(ctx, cmd); err != nil {
		return "", err
	}
	return "", nil
}

// agentClient returns an API client tunnelled through the SSH connection.
func (r *run) agentClient() *agentapi.Client {
	return agentapi.NewClient(agentapi.DefaultAddr, r.c.DialContext)
}

func (r *run) pushRecords(ctx context.Context) (string, error) {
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
			return "", fmt.Errorf("agent API not reachable: %w\n%s", err, logs)
		}
		time.Sleep(time.Second)
	}
	if info.NodeID != r.res.Identity.NodeID {
		return "", fmt.Errorf("agent reports node %s, expected %s", info.NodeID, r.res.Identity.NodeID)
	}
	recs, err := r.cfg.Records(r.res.Identity)
	if err != nil {
		return "", err
	}
	resp, err := cl.Apply(ctx, agentapi.ApplyRequest{Records: recs})
	if err != nil {
		return "", err
	}
	if len(resp.Rejected) > 0 {
		return "", fmt.Errorf("agent rejected records: %+v", resp.Rejected)
	}
	return fmt.Sprintf("%d sent, %d new", len(recs), resp.Applied), nil
}

func (r *run) selfCheck(ctx context.Context) (string, error) {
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
				return "", err
			}
			return "", fmt.Errorf("xray not healthy: running=%v error=%q", h.XrayRunning, h.LastError)
		}
		time.Sleep(time.Second)
	}
	out, err := r.sh(ctx, fmt.Sprintf(`ss -Htln 'sport = :%d'`, r.cfg.VLESSPort))
	if err != nil || strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("nothing listens on port %d", r.cfg.VLESSPort)
	}
	msg := fmt.Sprintf("agent %s, xray %s, port %d listening", h.AgentVersion, h.XrayVersion, r.cfg.VLESSPort)
	// From the admin's side: an unauthenticated TLS handshake must reach
	// the Reality camouflage target. Failure may be the admin's network,
	// so it is only a warning.
	if r.cfg.SNI != "" {
		addr := net.JoinHostPort(r.cfg.Target.Host, strconv.Itoa(r.cfg.VLESSPort))
		d := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: r.cfg.SNI})
		if err != nil {
			return "", warnf("%s; TLS check to %s failed: %v", msg, addr, err)
		}
		conn.Close()
		msg += ", TLS camouflage ok"
	}
	return msg, nil
}
