package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

const defaultSNI = "www.samsung.com"

func cmdServerAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server add")
	host := fs.String("host", "", "server IP or hostname (required)")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "root", "SSH login user: root, or a user with sudo rights (kvn then authorizes the cluster key\nfor root via sudo; the server is managed as root afterwards)")
	name := fs.String("name", "", "server name (default: host)")
	address := fs.String("address", "", "address clients connect to (default: host)")
	pwStdin := fs.Bool("password-stdin", false, "read the SSH password (also used for sudo) from the first line of stdin")
	identity := fs.String("identity", "", "SSH private key file for the initial login (e.g. a key the hoster installed)")
	vlessPort := fs.Int("vless-port", 443, "VLESS+Reality port")
	sni := fs.String("sni", defaultSNI, "Reality camouflage server name (a TLS 1.3 site reachable from the server)")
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
	if *name == "" {
		*name = *host
	}
	if !model.ValidID(*name) {
		return usageError("server add: name may contain only letters, digits, '.', '_' and '-'")
	}
	if *address == "" {
		*address = *host
	}
	if *dest == "" {
		*dest = net.JoinHostPort(*sni, "443")
	}
	cfg, err := e.home.Config()
	if err != nil {
		return err
	}
	signer, authorized, err := e.home.ClusterSSH()
	if err != nil {
		return err
	}
	rootKey, err := e.home.RootKey()
	if err != nil {
		return err
	}
	c, err := e.open(ctx, false)
	if err != nil {
		return err
	}
	var loginKeys []ssh.Signer
	if *identity != "" {
		k, err := loadLoginKey(*identity)
		if err != nil {
			return err
		}
		loginKeys = append(loginKeys, k)
	}
	password := ""
	if *pwStdin || *identity == "" {
		if password, err = readPassword(e, *user, *pwStdin); err != nil {
			return err
		}
	}
	target := sshx.Target{Host: *host, Port: *port, User: *user}

	// Host key: the pinned key of a known server, else the given
	// fingerprint, else trust on first use. All connections of this run
	// must present the same key.
	var pinned ssh.PublicKey
	for _, s := range c.servers {
		if s.Host == *host && s.SSHPort == *port {
			if pinned, _, _, _, err = ssh.ParseAuthorizedKey([]byte(s.HostKey)); err != nil {
				return err
			}
		}
	}
	var mu sync.Mutex
	hostKey := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()
		if pinned != nil {
			if !bytes.Equal(pinned.Marshal(), key.Marshal()) {
				return fmt.Errorf("host key mismatch: got %s, expected %s", sshx.Fingerprint(key), sshx.Fingerprint(pinned))
			}
			return nil
		}
		fp := sshx.Fingerprint(key)
		if *hostKeyFP != "" && fp != *hostKeyFP {
			return fmt.Errorf("host key fingerprint %s does not match --host-key %s", fp, *hostKeyFP)
		}
		if *hostKeyFP == "" {
			e.logf("trusting host key %s on first use", fp)
		}
		pinned = key
		return nil
	}

	nodeRecords := func(id agent.Public) ([]state.Record, error) {
		if id.ClusterID != cfg.ClusterID {
			return nil, fmt.Errorf("node is in cluster %s, not %s", id.ClusterID, cfg.ClusterID)
		}
		v := c.view()
		shortIDs := []string{model.NewShortID()}
		if old, ok := v.Nodes[id.NodeID]; ok && old.VLESS != nil && len(old.VLESS.ShortIDs) > 0 {
			shortIDs = old.VLESS.ShortIDs
		}
		node := model.Node{
			Name:    *name,
			Address: *address,
			NodeKey: id.NodeKey,
			Status:  model.NodeActive,
			VLESS: &model.VLESS{
				Port:        *vlessPort,
				SNI:         *sni,
				Dest:        *dest,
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
		if v.ClusterName == "" {
			if _, err := c.sign(model.KindCluster, cfg.ClusterID, model.Cluster{Name: cfg.ClusterName}, false); err != nil {
				return nil, err
			}
		}
		if err := e.home.SaveReplica(c.rep); err != nil {
			return nil, err
		}
		return c.rep.Missing(nil), nil
	}

	res, err := provision.Run(ctx, provision.Config{
		Target:        target,
		Password:      password,
		LoginKeys:     loginKeys,
		ClusterKey:    signer,
		AuthorizedKey: authorized,
		HostKey:       hostKey,
		RootKey:       rootKey,
		AgentBinary:   agentBinaryLoader(*agentDir),
		VLESSPort:     *vlessPort,
		Records:       nodeRecords,
		SNI:           *sni,
		SkipUpgrade:   *skipUpgrade,
		Progress:      func(ev provision.Event) { printEvent(e, ev) },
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
	// Servers are always managed as root with the cluster key (see
	// env.connect), whatever user was used for the initial login.
	srv := admin.Server{
		Name:    *name,
		Host:    *host,
		SSHPort: *port,
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pinned))),
		NodeID:  res.Identity.NodeID,
	}
	if err := e.home.PutServer(srv); err != nil {
		return err
	}
	// Pull whatever the node already had (re-adoption).
	if s, err := e.connect(ctx, srv); err == nil {
		if err := c.sync(ctx, s); err != nil {
			e.logf("warning: sync: %v", err)
		}
		s.Close()
	}
	if err := e.home.SaveReplica(c.rep); err != nil {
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
	e.logf("server %s %s: node %s, %s", *name, verb, res.Identity.NodeID, res.OS)
	fmt.Fprintln(e.out, res.Identity.NodeID)
	return nil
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

func printEvent(e *env, ev provision.Event) {
	mark := map[provision.Status]string{
		provision.Running: "..", provision.Done: "ok", provision.Skipped: "--",
		provision.Warning: "!!", provision.Failed: "XX",
	}[ev.Status]
	if ev.Status == provision.Running {
		e.logf("[%s] %s", mark, ev.Title)
		return
	}
	if ev.Message != "" {
		e.logf("[%s] %s: %s", mark, ev.Title, ev.Message)
	} else {
		e.logf("[%s] %s", mark, ev.Title)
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
		p := filepath.Join(d, "kvn-agent-linux-"+arch)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("agent binary for linux/%s: %w (build it with \"make agents\" or pass --agent-dir)", arch, err)
		}
		return b, nil
	}
}

func (e *env) findServer(name string) (admin.Server, error) {
	list, err := e.home.Servers()
	if err != nil {
		return admin.Server{}, err
	}
	for _, s := range list {
		if s.Name == name {
			return s, nil
		}
	}
	return admin.Server{}, fmt.Errorf("no server %q", name)
}

func cmdServerList(ctx context.Context, e *env, args []string) error {
	c, err := e.open(ctx, false)
	if err != nil {
		return err
	}
	v := c.view()
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tHOST\tNODE\tSTATUS\tVLESS")
	for _, s := range c.servers {
		status, vl := "missing record", ""
		if n, ok := v.Nodes[s.NodeID]; ok {
			status = n.Status
			if n.VLESS != nil {
				vl = fmt.Sprintf("%s:%d sni=%s", n.Address, n.VLESS.Port, n.VLESS.SNI)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", s.Name, s.Host, s.NodeID, status, vl)
	}
	return tw.Flush()
}

func cmdServerStatus(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server status")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	list, err := e.home.Servers()
	if err != nil {
		return err
	}
	failed := 0
	for _, srv := range list {
		if len(pos) > 0 && srv.Name != pos[0] {
			continue
		}
		s, err := e.connect(ctx, srv)
		if err != nil {
			fmt.Fprintf(e.out, "%s: unreachable: %v\n", srv.Name, err)
			failed++
			continue
		}
		h, err := s.api.Health(ctx)
		s.Close()
		if err != nil {
			fmt.Fprintf(e.out, "%s: agent error: %v\n", srv.Name, err)
			failed++
			continue
		}
		fmt.Fprintf(e.out, "%s (node %s)\n", srv.Name, h.NodeID)
		fmt.Fprintf(e.out, "  agent %s, xray %s, xray running: %v, users loaded: %d\n", h.AgentVersion, h.XrayVersion, h.XrayRunning, h.XrayUsers)
		fmt.Fprintf(e.out, "  cpu %.1f%%, load %.2f, mem %s / %s, disk %s / %s, uptime %s\n",
			h.CPUPercent, h.Load1, bytesHuman(h.MemUsed), bytesHuman(h.MemTotal),
			bytesHuman(h.DiskUsed), bytesHuman(h.DiskTotal), (time.Duration(h.UptimeSec) * time.Second).String())
		if !h.LastPoll.IsZero() {
			fmt.Fprintf(e.out, "  last traffic poll: %s\n", h.LastPoll.Format(time.RFC3339))
		}
		if h.LastError != "" {
			fmt.Fprintf(e.out, "  last error: %s\n", h.LastError)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d server(s) unhealthy", failed)
	}
	return nil
}

func cmdServerRemove(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "server remove")
	uninstall := fs.Bool("uninstall", false, "also stop kvn services and delete kvn files on the server")
	revokeVouched := fs.Bool("revoke-vouched", false, "revoke admin keys this server added through root recovery\n(default: keep them valid by listing them in the cluster settings)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("server remove NAME")
	}
	srv, err := e.findServer(pos[0])
	if err != nil {
		return err
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	rec, err := c.sign(model.KindNode, srv.NodeID, nil, true)
	if err != nil {
		return err
	}
	recs := []state.Record{rec}
	// A removed node can no longer vouch for admins, and replicas check
	// admins it vouched for earlier against its node record: keep them
	// by listing them, or revoke them.
	more, err := c.handleVouched(srv.NodeID, *revokeVouched)
	if err != nil {
		return err
	}
	recs = append(recs, more...)
	if err := c.commit(ctx, recs...); err != nil {
		e.logf("warning: %v", err)
	}
	if *uninstall {
		var sess *session
		for _, s := range c.sessions {
			if s.srv.Name == srv.Name {
				sess = s
			}
		}
		if sess == nil {
			return fmt.Errorf("server %s unreachable; not uninstalled, kept in the server list", srv.Name)
		}
		_, err := sess.ssh.Run(ctx, "systemctl disable --now kvn-agent.service kvn-xray.service kvn-firewall.service 2>/dev/null; "+
			"rm -f /etc/systemd/system/kvn-agent.service /etc/systemd/system/kvn-xray.service /etc/systemd/system/kvn-firewall.service; "+
			"systemctl daemon-reload; rm -rf /usr/local/lib/kvn /etc/kvn /var/lib/kvn", nil)
		if err != nil {
			return fmt.Errorf("uninstall: %w", err)
		}
		e.logf("kvn removed from %s (SSH hardening, fail2ban and the cluster SSH key were left in place)", srv.Name)
	}
	if err := e.home.RemoveServer(srv.Name); err != nil {
		return err
	}
	e.logf("server %s removed", srv.Name)
	return nil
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
