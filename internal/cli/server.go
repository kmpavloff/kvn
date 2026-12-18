package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"kvn/internal/adminops"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
)

func cmdServerAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server add")
	host := fs.String("host", "", "server IP or hostname (required)")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "root", "SSH login user: root, or a user with sudo rights (kvn then authorizes the cluster key\nfor root via sudo; the server is managed as root afterwards)")
	name := fs.String("name", "", "server name (default: host)")
	address := fs.String("address", "", "address clients connect to (default: host)")
	pwStdin := fs.Bool("password-stdin", false, "read the SSH password (also used for sudo) from the first line of stdin")
	identity := fs.String("identity", "", "SSH private key file for the initial login (e.g. a key the hoster installed);\nif it is encrypted, kvn asks for its passphrase")
	passFile := fs.String("identity-passphrase-file", "", "read the passphrase of the --identity key from the first line of this file\n(default: ask at the terminal)")
	vlessPort := fs.Int("vless-port", 443, "VLESS+Reality port")
	sni := fs.String("sni", adminops.DefaultSNI, "Reality camouflage server name (a TLS 1.3 site reachable from the server)")
	dest := fs.String("dest", "", "Reality target host:port (default: SNI:443)")
	agentDir := fs.String("agent-dir", "", "directory with kvn-agent-linux-{amd64,arm64} (default: $KVN_AGENT_DIR or next to kvn)")
	hostKeyFP := fs.String("host-key", "", "expected SSH host key fingerprint (SHA256:...); default: trust on first use")
	skipUpgrade := fs.Bool("skip-upgrade", false, "skip apt-get upgrade (testing)")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if *host == "" {
		return usageError("server add: --host is required")
	}
	if *passFile != "" && *identity == "" {
		return usageError("server add: --identity-passphrase-file needs --identity")
	}
	if *name == "" {
		*name = *host
	}
	if !model.ValidID(*name) {
		return usageError("server add: name may contain only letters, digits, '.', '_' and '-'")
	}
	// Fail on an unusable home before asking for a password.
	if _, err := e.home.Config(); err != nil {
		return err
	}
	if _, _, err := e.home.ClusterSSH(); err != nil {
		return err
	}
	if _, err := e.home.RootKey(); err != nil {
		return err
	}
	if _, err := e.home.Replica(); err != nil {
		return err
	}
	var loginKeys []ssh.Signer
	if *identity != "" {
		k, err := loadLoginKey(e, *identity, *passFile)
		if err != nil {
			return err
		}
		loginKeys = append(loginKeys, k)
	}
	password := ""
	if *pwStdin || *identity == "" {
		var err error
		if password, err = readPassword(e, *user, *pwStdin); err != nil {
			return err
		}
	}
	e.ops.AgentBinary = agentBinaryLoader(*agentDir)
	res, err := e.ops.ServerAdd(ctx, adminops.ServerAddRequest{
		LoginRequest: adminops.LoginRequest{Host: *host, Port: *port, User: *user, Password: password,
			LoginKeys: loginKeys, HostKeyFingerprint: *hostKeyFP},
		Name:        *name,
		Address:     *address,
		VLESSPort:   *vlessPort,
		SNI:         *sni,
		Dest:        *dest,
		SkipUpgrade: *skipUpgrade,
	})
	password = ""
	if err != nil {
		if errors.Is(err, provision.ErrForeignCluster) {
			return fmt.Errorf("%w\nThe server was not modified.", err)
		}
		if errors.Is(err, provision.ErrRootLoginRejected) {
			return fmt.Errorf("%w\nIf the server has a user with sudo rights, pass it with --user NAME and give that user's password.", err)
		}
		return err
	}
	if len(res.Warnings) > 0 {
		e.logf("finished with warnings:")
		for _, w := range res.Warnings {
			e.logf("  - %s", w)
		}
	}
	verb := "added"
	if res.Existing {
		verb = "re-adopted (existing state kept)"
	}
	e.logf("server %s %s: node %s, %s", res.Name, verb, res.NodeID, res.OS)
	fmt.Fprintln(e.out, res.NodeID)
	return nil
}

func printEvent(e *env, ev provision.Event) {
	mark := map[provision.Status]string{
		provision.Running: "..", provision.Done: "ok", provision.Skipped: "--",
		provision.Warning: "!!", provision.Failed: "XX", provision.Progress: "..",
	}[ev.Status]
	title := ev.Title
	if ev.Server != "" {
		title = ev.Server + ": " + title
	}
	if ev.Status == provision.Running {
		e.logf("[%s] %s", mark, title)
		return
	}
	if ev.Message != "" {
		e.logf("[%s] %s: %s", mark, title, ev.Message)
	} else {
		e.logf("[%s] %s", mark, title)
	}
}

// readPassword reads the SSH password without echo, or from stdin.
func readPassword(e *env, user string, fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(e.in).ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	f, ok := e.in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return "", nil // key-only (e.g. re-run after hardening)
	}
	fmt.Fprintf(e.log, "SSH password for %s (empty to use the cluster key): ", user)
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(e.log)
	return string(b), err
}

func agentBinaryLoader(dir string) func(string) ([]byte, error) {
	return func(arch string) ([]byte, error) {
		d := dir
		if d == "" {
			d = os.Getenv("KVN_AGENT_DIR")
		}
		if d == "" {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			d = filepath.Dir(exe)
		}
		p := filepath.Join(d, adminops.AgentBinaryName(arch))
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("agent binary for linux/%s: %w (build it with \"make agents\" or pass --agent-dir)", arch, err)
		}
		return b, nil
	}
}

func cmdServerList(ctx context.Context, e *env, args []string) error {
	list, err := e.ops.ServerList(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tHOST\tNODE\tSTATUS\tVLESS")
	for _, s := range list {
		vl := ""
		if s.VLESSPort != 0 {
			vl = fmt.Sprintf("%s:%d sni=%s", s.Address, s.VLESSPort, s.SNI)
		}
		host := s.Host
		if !s.Managed {
			host = "- (no SSH from here)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", s.Name, host, s.NodeID, s.Status, vl)
	}
	return tw.Flush()
}

func cmdServerStatus(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server status")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	name := ""
	if len(pos) > 0 {
		name = pos[0]
	}
	list, err := e.ops.ServerStatus(ctx, name)
	if err != nil {
		return err
	}
	failed := 0
	now := time.Now()
	for _, st := range list {
		h := st.Health
		switch st.Problem {
		case "unreachable":
			fmt.Fprintf(e.out, "%s: unreachable: %s\n", st.Name, st.Error)
			failed++
		case "agent_error":
			fmt.Fprintf(e.out, "%s: agent error: %s\n", st.Name, st.Error)
			failed++
		case "not_managed":
			fmt.Fprintf(e.out, "%s: not managed from this home: %s\n", st.Name, st.Error)
		default:
			via := map[string]string{adminops.PathVLESS: ", inside VLESS", adminops.PathSSH: ", over SSH"}[st.Path]
			fmt.Fprintf(e.out, "%s (node %s%s)\n", st.Name, h.NodeID, via)
			if !st.Managed {
				fmt.Fprintf(e.out, "  no SSH from this home: upgrade its agent or uninstall kvn from a home that can log in to it\n")
			}
		}
		if h == nil {
			continue
		}
		if v := h.Via; v != nil {
			fmt.Fprintf(e.out, "  as of its report via %s, made %s (node %s):\n", v.Name, ago(time.Duration(v.AgeSec)*time.Second), h.NodeID)
		}
		old := ""
		if st.Outdated {
			old = " (outdated: run \"kvn server upgrade\")"
		}
		fmt.Fprintf(e.out, "  agent %s%s, xray %s, xray running: %v, users loaded: %d\n", h.AgentVersion, old, h.XrayVersion, h.XrayRunning, h.XrayUsers)
		fmt.Fprintf(e.out, "  cpu %.1f%%, load %.2f, mem %s / %s, disk %s / %s, uptime %s\n",
			h.CPUPercent, h.Load1, bytesHuman(h.MemUsed), bytesHuman(h.MemTotal),
			bytesHuman(h.DiskUsed), bytesHuman(h.DiskTotal), (time.Duration(h.UptimeSec) * time.Second).String())
		if !h.LastPoll.IsZero() {
			fmt.Fprintf(e.out, "  last traffic poll: %s\n", h.LastPoll.Format(time.RFC3339))
		}
		if h.LastError != "" {
			fmt.Fprintf(e.out, "  last error: %s\n", h.LastError)
		}
		if h.AgentVersion != "" && !h.Info.Has(agentapi.FeatureRouting) {
			fmt.Fprintf(e.out, "  devices do not get the network's routing rules through this server yet: upgrade it\n")
		}
		// A report's sync times are on the node's clock when it made the
		// report: show them as of then.
		at := now
		if h.Via != nil {
			at = h.Via.ReportTime
		}
		for _, p := range h.Peers {
			fmt.Fprintf(e.out, "  sync with %s (node %s): %s\n", p.Name, p.NodeID, peerSyncText(p, at))
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d server(s) unhealthy", failed)
	}
	return nil
}

func cmdServerSet(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server set")
	status := fs.String("status", "", "active, excluded (alias disabled: not handed to clients) or retiring (alias draining: the last candidate)")
	force := fs.Bool("force", false, "allow taking the last active server out")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *status == "" {
		return usageError("server set NAME --status active|excluded|retiring [--force]")
	}
	info, err := e.ops.ServerSet(ctx, pos[0], *status, *force)
	if err != nil {
		return err
	}
	e.logf("server %s is %s", info.Name, info.Status)
	return nil
}

func cmdServerRemove(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server remove")
	compromised := fs.Bool("compromised", false, "the server may have been broken into: drop everything it signed on every server\n"+
		"(its traffic stops counting, enrollments made only through it are lost) and replace the node-to-node credential")
	keep := fs.Bool("keep-files", false, "leave kvn installed on the server (by default it is uninstalled if reachable)")
	fs.Bool("uninstall", true, "uninstall kvn from the server if reachable (the default; kept for compatibility)")
	force := fs.Bool("force", false, "allow removing the last active server")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("server remove NAME [--compromised] [--keep-files] [--force]")
	}
	res, err := e.ops.ServerRemove(ctx, adminops.ServerRemoveRequest{Name: pos[0], Compromised: *compromised, KeepFiles: *keep, Force: *force})
	if err != nil {
		return err
	}
	how := "removed"
	if res.Compromised {
		how = "removed as compromised"
	}
	e.logf("server %s %s", res.Name, how)
	return nil
}

func cmdServerUpgrade(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server upgrade")
	all := fs.Bool("all", false, "upgrade every server, one by one")
	agentDir := fs.String("agent-dir", "", "directory with kvn-agent-linux-{amd64,arm64} (default: $KVN_AGENT_DIR or next to kvn)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if *all == (len(pos) > 0) {
		return usageError("server upgrade NAME... | --all")
	}
	e.ops.AgentBinary = agentBinaryLoader(*agentDir)
	res, err := e.ops.ServerUpgrade(ctx, adminops.ServerUpgradeRequest{Names: pos, All: *all})
	if err != nil {
		return err
	}
	e.logf("upgraded: %s", strings.Join(res.Upgraded, ", "))
	return nil
}

// peerSyncText describes a node's exchange with one neighbour.
func peerSyncText(p agentapi.PeerStatus, now time.Time) string {
	last := "no successful round yet"
	if !p.LastSync.IsZero() {
		last = "last round " + ago(now.Sub(p.LastSync))
	}
	switch {
	case p.Error != "":
		return "failing (" + p.Error + "); " + last
	case p.LastSync.IsZero():
		return "waiting for the first round"
	case p.InSync:
		return "in sync, " + last
	default:
		return "not in sync yet, " + last
	}
}

// ago renders a duration as "40s ago", "12m ago", "3h ago".
func ago(d time.Duration) string {
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	default:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	}
}

func bytesHuman(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
