package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"kvn/internal/adminlink"
	"kvn/internal/adminops"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
)

// Admin keys and root recovery (docs/ARCHITECTURE.md, 4.2 and 5.5).

// hostList collects repeated --host flags.
type hostList []string

func (h *hostList) String() string     { return strings.Join(*h, ",") }
func (h *hostList) Set(v string) error { *h = append(*h, v); return nil }

// cmdAdminRecover moves servers to a new root key after every admin key is
// lost (docs/ARCHITECTURE.md 5.5, docs/M3.md 7.6): into an empty home, all
// listed servers at once with one new root; in the home of an earlier
// recovery, a server of the same old cluster that was not reachable then.
// Devices keep working; old admin keys lose all power over the servers.
func cmdAdminRecover(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin recover")
	var hosts hostList
	fs.Var(&hosts, "host", "server IP or hostname, or HOST:PORT (required; repeat for several servers)")
	port := fs.Int("port", 22, "SSH port (for hosts given without one)")
	user := fs.String("user", "root", "SSH login user: root, or a user with sudo rights")
	identity := fs.String("identity", "", "SSH private key file for the login (e.g. a key the hoster installed);\nif it is encrypted, kvn asks for its passphrase once")
	passFile := fs.String("identity-passphrase-file", "", "read the passphrase of the --identity key from the first line of this file\n(default: ask at the terminal)")
	pwStdin := fs.Bool("password-stdin", false, "read the SSH passwords (also used for sudo) from stdin, one line per host in order")
	hostKeyFP := fs.String("host-key", "", "expected SSH host key fingerprint (SHA256:...; one server only); default: trust on first use")
	name := fs.String("name", "", "name for the server in this home (one server only; default: its name in the cluster)")
	keepOld := fs.Bool("keep-old-ssh-keys", false, "keep other kvn cluster SSH keys (e.g. the lost one) authorized for root on the servers")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if len(hosts) == 0 {
		return usageError("admin recover: --host is required")
	}
	if *passFile != "" && *identity == "" {
		return usageError("admin recover: --identity-passphrase-file needs --identity")
	}
	if (*name != "" || *hostKeyFP != "") && len(hosts) > 1 {
		return usageError("admin recover: --name and --host-key need a single --host")
	}
	if *name != "" && !model.ValidID(*name) {
		return usageError("admin recover: name may contain only letters, digits, '.', '_' and '-'")
	}
	// Refuse a home that can take no recovery before asking for a password.
	if e.home.Initialized() {
		var st struct{}
		if err := e.home.RecoveryState(&st); err != nil {
			_, _, _, err := e.home.PrepareRecovery()
			return err
		}
	}
	var loginKeys []ssh.Signer
	if *identity != "" {
		k, err := loadLoginKey(e, *identity, *passFile)
		if err != nil {
			return err
		}
		loginKeys = append(loginKeys, k)
	}
	req := adminops.RecoverRequest{KeepOldSSHKeys: *keepOld}
	in := bufio.NewReader(e.in)
	for _, h := range hosts {
		host, p := h, *port
		if hh, ps, err := net.SplitHostPort(h); err == nil {
			n, err := strconv.Atoi(ps)
			if err != nil || n < 1 || n > 65535 {
				return usageError("admin recover: bad port in " + h)
			}
			host, p = hh, n
		}
		password := ""
		switch {
		case *pwStdin:
			line, err := in.ReadString('\n')
			if err != nil && line == "" {
				return fmt.Errorf("read the password for %s from stdin: %w", host, err)
			}
			password = strings.TrimRight(line, "\r\n")
		case *identity == "":
			var err error
			if len(hosts) > 1 {
				fmt.Fprintf(e.log, "%s: ", host)
			}
			if password, err = readPassword(e, *user, false); err != nil {
				return err
			}
		}
		req.Hosts = append(req.Hosts, adminops.RecoverHost{Name: *name, LoginRequest: adminops.LoginRequest{Host: host, Port: p,
			User: *user, Password: password, LoginKeys: loginKeys, HostKeyFingerprint: *hostKeyFP}})
	}
	res, err := e.ops.Recover(ctx, req)
	for i := range req.Hosts {
		req.Hosts[i].Password = ""
	}
	if err != nil {
		if errors.Is(err, provision.ErrRootLoginRejected) {
			return fmt.Errorf("%w\nIf the server has a user with sudo rights, pass it with --user NAME.", err)
		}
		return err
	}
	var names []string
	for _, s := range res.Servers {
		names = append(names, s.Name)
	}
	e.logf("admin home %s: server(s) %s now belong to a NEW cluster %q, id %s", e.home.Dir, strings.Join(names, ", "), res.ClusterName, res.ClusterID)
	if res.OldClusterID != "" && res.OldClusterID != res.ClusterID {
		e.logf("old cluster id: %s; the old root key and every old admin key have no power over these servers any more", res.OldClusterID)
	}
	if res.OtherServers > 0 {
		e.logf("the cluster has %d other server(s) this home cannot log in to: %s", res.OtherServers, strings.Join(res.Others, ", "))
		e.logf("each stays in the old cluster until it is recovered the same way (kvn admin recover --host ... in this home);")
		e.logf("remove the ones that are lost for good with \"kvn server remove NAME\"")
	}
	fmt.Fprintln(e.out, res.ClusterID)
	return nil
}

// loadLoginKey reads the SSH private key for the first login. An
// encrypted key is opened with the first line of passFile or, without
// one, with a passphrase typed at the terminal (no echo; three tries, as
// ssh does). The passphrase is cleared as soon as the key is open; the key
// is only in memory, for this command.
func loadLoginKey(e *env, path, passFile string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	encrypted, err := sshx.KeyEncrypted(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !encrypted {
		k, err := sshx.ParseLoginKey(b, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return k, nil
	}
	if passFile != "" {
		pass, err := readPassphraseFile(passFile)
		if err != nil {
			return nil, err
		}
		defer clear(pass)
		return openLoginKey(path, b, pass)
	}
	f, ok := e.in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, fmt.Errorf("%s: %w; type it in a terminal or pass --identity-passphrase-file FILE", path, sshx.ErrPassphraseNeeded)
	}
	for try := 1; ; try++ {
		fmt.Fprintf(e.log, "Passphrase for key %s: ", path)
		pass, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(e.log)
		if err != nil {
			clear(pass)
			return nil, fmt.Errorf("read the passphrase: %w", err)
		}
		k, err := openLoginKey(path, b, pass)
		clear(pass)
		if errors.Is(err, sshx.ErrWrongPassphrase) && try < 3 {
			e.logf("wrong passphrase, try again")
			continue
		}
		return k, err
	}
}

func openLoginKey(path string, key, pass []byte) (ssh.Signer, error) {
	k, err := sshx.ParseLoginKey(key, pass)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// readPassphraseFile reads the first line of a file (like --password-stdin
// reads stdin); the caller clears the result.
func readPassphraseFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the key passphrase: %w", err)
	}
	line := b
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		line = b[:i]
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	pass := append([]byte(nil), line...)
	clear(b)
	return pass, nil
}

func cmdAdminList(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin list")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	list, err := e.ops.AdminList(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tROLE\tSTATUS\tNAME\tPLATFORM\tSSH\t")
	for _, a := range list {
		role, status, mark, ssh := "admin", "active", "", "no"
		if a.Root {
			role = "root"
		}
		if a.Revoked {
			status = "revoked"
		}
		if a.Self {
			mark = "<- this home"
		}
		if a.SSH {
			ssh = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, role, status, dash(a.Name), dash(a.Platform), ssh, mark)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdAdminRevoke(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin revoke")
	discard := fs.Bool("discard", false, "drop what the key signed instead of re-signing it (e.g. the key was stolen)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("admin revoke KEY [--discard]")
	}
	res, err := e.ops.AdminRevoke(ctx, pos[0], *discard)
	if err != nil {
		return err
	}
	if *discard {
		e.logf("admin key %s revoked; the %d record(s) it signed are gone from every server", res.Key, len(res.Records))
	} else {
		e.logf("admin key %s revoked; the %d record(s) it signed are now signed by the root key", res.Key, len(res.Records))
	}
	return nil
}

// Second admin devices (docs/ADMINS.md, 3): the root key's "pair" and
// "grant", the new device's "join". The links carry a pairing secret and
// go to the results (stdout), never the log.

func cmdAdminPair(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin pair")
	name := fs.String("name", "", "suggested name for the new device (it can change it)")
	ttl := fs.Duration("ttl", adminops.DefaultPairTTL, "how long the invite is valid (at most 24h)")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	list := fs.Bool("list", false, "list the admin invites not used yet")
	cancel := fs.String("cancel", "", "cancel the admin invite with this ID")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *list && *cancel != "" {
		return usageError("admin pair [--name NAME] [--ttl 1h] [--qr] | --list | --cancel ID")
	}
	switch {
	case *list:
		l, err := e.ops.AdminPairings(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "INVITE\tVALID UNTIL\tNAME\t")
		for _, p := range l {
			fmt.Fprintf(tw, "%s\t%s\t%s\t\n", p.PairingID, p.ExpiresAt.Local().Format("2006-01-02 15:04"), dash(p.Name))
		}
		return tw.Flush()
	case *cancel != "":
		if err := e.ops.AdminPairCancel(ctx, *cancel); err != nil {
			return err
		}
		e.logf("admin invite %s cancelled", *cancel)
		return nil
	}
	res, err := e.ops.AdminPair(ctx, adminops.PairRequest{Name: *name, TTL: *ttl})
	if err != nil {
		return err
	}
	fmt.Fprintln(e.out, res.Link)
	if *qr {
		if err := printQR(e.out, res.Link); err != nil {
			return err
		}
	}
	e.logf("admin invite %s, valid once until %s (servers %s)", res.PairingID, res.ExpiresAt.Local().Format("2006-01-02 15:04"), strings.Join(res.Nodes, ", "))
	e.logf("open it on the new device (kvn admin join LINK --name NAME, or the app); whoever has it can ask for admin access,")
	e.logf("so send it only to yourself. Then grant the device's answer here: kvn admin grant REQUEST")
	return nil
}

func cmdAdminGrant(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin grant")
	name := fs.String("name", "", "name for the device (default: the name it gave)")
	yes := fs.Bool("yes", false, "do not ask for confirmation (compare the fingerprint anyway)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("admin grant REQUEST [--name NAME] [--yes]")
	}
	ri, err := e.ops.AdminInspectRequest(ctx, pos[0])
	if err != nil {
		return err
	}
	if !ri.Valid {
		return &adminops.Error{Code: ri.Error, Err: errors.New(ri.Message)}
	}
	shown := ri.Name
	if *name != "" {
		shown = *name
	}
	e.logf("New admin device: %q, %s", shown, ri.Platform)
	e.logf("Fingerprint: %s", ri.Fingerprint)
	e.logf("It will manage people, devices and servers of the network. Confirm only if it is your device")
	e.logf("and this fingerprint is the one on its screen (compare in person or by voice).")
	if !*yes {
		fmt.Fprint(e.log, "Type yes to grant: ")
		line, _ := bufio.NewReader(e.in).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			return errors.New("not granted")
		}
	}
	res, err := e.ops.AdminGrant(ctx, pos[0], *name)
	if err != nil {
		return err
	}
	e.logf("admin access granted to %q (key %s); it finishes on the device by itself", res.Name, res.Key)
	fmt.Fprintln(e.out, res.Key)
	return nil
}

func cmdAdminJoin(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin join")
	name := fs.String("name", "", "name of this device (default: the one the invite suggests)")
	resume := fs.Bool("resume", false, "wait again for the grant of the pending join")
	cancel := fs.Bool("cancel", false, "forget the pending join and its key")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	usage := usageError("admin join LINK [--name NAME] | --resume | --cancel")
	switch {
	case *cancel:
		if len(pos) != 0 || *resume {
			return usage
		}
		if err := e.ops.AdminJoinCancel(ctx); err != nil {
			return err
		}
		e.logf("the pending join was cancelled")
		return nil
	case *resume:
		if len(pos) != 0 {
			return usage
		}
		st, err := e.ops.ClusterState(ctx)
		if err != nil {
			return err
		}
		if st.Join == nil {
			return &adminops.Error{Code: adminops.CodeNotFound, Err: errors.New("this home is not joining a network")}
		}
		e.logf("fingerprint of this device: %s", st.Join.Fingerprint)
	default:
		if len(pos) != 1 {
			return usage
		}
		ji, err := e.ops.AdminJoin(ctx, adminops.JoinRequest{Link: pos[0], Name: *name})
		if err != nil {
			return err
		}
		e.logf("network %q (ID %s): this device %q becomes an admin of it, with its own key;", ji.ClusterName, adminlink.Fingerprint(ji.ClusterID), ji.Name)
		e.logf("it will manage people, devices and servers inside VLESS.")
		e.logf("Show this request to the main device (scan the QR code or send the text):")
		fmt.Fprintln(e.out, ji.Request)
		if err := printQR(e.out, ji.Request); err != nil {
			return err
		}
		e.logf("fingerprint of this device: %s (the main device shows the same one)", ji.Fingerprint)
	}
	info, err := e.ops.AdminJoinWait(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return fmt.Errorf("stopped waiting; the join is kept: kvn admin join --resume")
		}
		return err
	}
	e.logf("this home %s now manages network %q (%s) with admin key %s", e.home.Dir, info.Name, info.ID, info.AdminKey)
	e.logf("its files hold the access of every device of the network (0600, not encrypted): keep the disk encrypted")
	fmt.Fprintln(e.out, info.AdminKey)
	return nil
}

func cmdAdminRename(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin rename")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageError("admin rename KEY NAME")
	}
	res, err := e.ops.AdminRename(ctx, pos[0], pos[1])
	if err != nil {
		return err
	}
	e.logf("admin key %s is now %q", res.ID, res.Name)
	return nil
}

func cmdAdminLeave(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin leave")
	force := fs.Bool("force", false, "also for the device holding the root key")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError("admin leave [--force]")
	}
	dir := filepath.Clean(e.home.Dir)
	aside := dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
	if err := e.ops.AdminLeave(ctx, aside, *force); err != nil {
		return err
	}
	e.logf("this home no longer manages a network; its data was moved to %s", aside)
	return nil
}
