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
		role, status, mark, ssh := "helper", "active", "", "no"
		switch {
		case a.Root:
			role = "root"
		case a.SSH:
			role = "co-owner"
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
	discard := fs.Bool("discard", false, "drop what the key signed instead of re-signing it (e.g. the device may be in the wrong hands);\nthe servers it added or changed are kept unless --keep says otherwise")
	var keep hostList
	fs.Var(&keep, "keep", "with --discard: keep (re-sign) this record of the key, kind/id as --plan lists it (repeat;\n\"none\": keep nothing but the service records)")
	planOnly := fs.Bool("plan", false, "only show what the revocation would re-sign and drop")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || len(keep) > 0 && !*discard {
		return usageError("admin revoke KEY [--discard [--keep REF ...]] [--plan]")
	}
	if *planOnly {
		p, err := e.ops.AdminRevokePlan(ctx, pos[0], *discard)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RECORD\tGROUP\tNAME\tACTION\t")
		for _, it := range p.Items {
			action := "drop"
			if it.Keep {
				action = "re-sign"
			}
			if it.Choice {
				action += " (--keep)"
			}
			name := it.Name
			if it.Client != "" {
				name += " (" + it.Client + ")"
			}
			if it.Deleted {
				name += " [deleted]"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t\n", it.Ref, it.Group, dash(name), action)
		}
		return tw.Flush()
	}
	var keepRefs []string
	if *discard && len(keep) > 0 {
		keepRefs = []string{}
		for _, k := range keep {
			if k != "none" {
				keepRefs = append(keepRefs, k)
			}
		}
	}
	res, err := e.ops.AdminRevoke(ctx, pos[0], *discard, keepRefs)
	if err != nil {
		return err
	}
	if *discard {
		e.logf("admin key %s revoked; of the %d record(s) it signed, %d are gone from every server, %d are now signed by the root key",
			res.Key, len(res.Records), len(res.Dropped), len(res.Kept))
		e.logf("people and devices it only changed are gone too; if the device may be in the wrong hands, give the apps new links")
		e.logf("(kvn device invite DEVICE --reset) and routers new static links: it knew the access of every device")
	} else {
		e.logf("admin key %s revoked; the %d record(s) it signed are now signed by the root key", res.Key, len(res.Records))
	}
	if res.SSH {
		if len(res.SSHRemoved) > 0 {
			e.logf("its server login was removed from %s", strings.Join(res.SSHRemoved, ", "))
		}
		if len(res.SSHPending) > 0 {
			e.logf("its server login is still on %s: it goes at the next login over SSH of an admin with server login", strings.Join(res.SSHPending, ", "))
		}
	}
	return nil
}

// Second admin devices (docs/ADMINS.md, 3): the root key's "pair" and
// "grant", the new device's "join". The links carry a pairing secret and
// go to the results (stdout), never the log.

func cmdAdminPair(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin pair")
	name := fs.String("name", "", "suggested name for the new device (it can change it)")
	noSSH := fs.Bool("no-ssh", false, "a helper: management inside VLESS only, no server login (default: a co-owner,\nwho logs in to the servers with its own SSH key and can become the main device)")
	ttl := fs.Duration("ttl", adminops.DefaultPairTTL, "how long the invite is valid (at most 24h)")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	list := fs.Bool("list", false, "list the admin invites not used yet")
	cancel := fs.String("cancel", "", "cancel the admin invite with this ID")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *list && *cancel != "" {
		return usageError("admin pair [--name NAME] [--no-ssh] [--ttl 1h] [--qr] | --list | --cancel ID")
	}
	switch {
	case *list:
		l, err := e.ops.AdminPairings(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "INVITE\tVALID UNTIL\tNAME\tROLE\t")
		for _, p := range l {
			role := "helper"
			if p.SSH {
				role = "co-owner"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t\n", p.PairingID, p.ExpiresAt.Local().Format("2006-01-02 15:04"), dash(p.Name), role)
		}
		return tw.Flush()
	case *cancel != "":
		if err := e.ops.AdminPairCancel(ctx, *cancel); err != nil {
			return err
		}
		e.logf("admin invite %s cancelled", *cancel)
		return nil
	}
	res, err := e.ops.AdminPair(ctx, adminops.PairRequest{Name: *name, SSH: !*noSSH, TTL: *ttl})
	if err != nil {
		return err
	}
	fmt.Fprintln(e.out, res.Link)
	if *qr {
		if err := printQR(e.out, res.Link); err != nil {
			return err
		}
	}
	role := "a helper (management inside VLESS, no server login)"
	if res.SSH {
		role = "a co-owner (management and server login as root with its own SSH key)"
	}
	e.logf("admin invite %s for %s, valid once until %s (servers %s)", res.PairingID, role, res.ExpiresAt.Local().Format("2006-01-02 15:04"), strings.Join(res.Nodes, ", "))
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
	if ri.SSH {
		e.logf("It will manage people, devices and servers of the network and log in to the servers as root.")
		e.logf("If this device gets lost, it can become the main device. Confirm only if it is your device")
	} else {
		e.logf("It will manage people, devices and servers of the network. Confirm only if it is your device")
	}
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
	if res.SSH {
		var ok, pending []string
		for _, r := range res.SSHServers {
			if r.OK {
				ok = append(ok, r.Server)
			} else {
				pending = append(pending, r.Server)
			}
		}
		if len(ok) > 0 {
			e.logf("server login: %s", strings.Join(ok, ", "))
		}
		if len(pending) > 0 {
			e.logf("server login not yet on %s: it is added at the next login over SSH of an admin with server login", strings.Join(pending, ", "))
		}
	}
	fmt.Fprintln(e.out, res.Key)
	return nil
}

func cmdAdminJoin(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin join")
	name := fs.String("name", "", "name of this device (default: the one the invite suggests)")
	noSSH := fs.Bool("no-ssh", false, "do not ask for server login even if the invite offers it (a helper)")
	resume := fs.Bool("resume", false, "wait again for the grant of the pending join")
	cancel := fs.Bool("cancel", false, "forget the pending join and its key")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	usage := usageError("admin join LINK [--name NAME] [--no-ssh] | --resume | --cancel")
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
		req := adminops.JoinRequest{Link: pos[0], Name: *name}
		if *noSSH {
			req.SSH = new(bool)
		}
		ji, err := e.ops.AdminJoin(ctx, req)
		if err != nil {
			return err
		}
		e.logf("network %q (ID %s): this device %q becomes an admin of it, with its own key;", ji.ClusterName, adminlink.Fingerprint(ji.ClusterID), ji.Name)
		if ji.SSH {
			e.logf("it will manage people, devices and servers, and log in to the servers as root with its own SSH key.")
		} else {
			e.logf("it will manage people, devices and servers inside VLESS.")
		}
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
	if info.SSH {
		e.logf("and its SSH key logs in to the servers as root")
	}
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

// cmdAdminTakeover makes a co-owner the main device (docs/ADMINS.md, 5.2).
func cmdAdminTakeover(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin takeover")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError("admin takeover [--yes]")
	}
	if err := e.ops.CheckTakeover(); err != nil {
		return err
	}
	e.logf("If the main device just broke, nothing needs doing: this device manages the network as it is.")
	e.logf("Becoming the main device is for adding and revoking admin devices, or when the main device may be")
	e.logf("in the wrong hands. The network gets a new key; the apps of the family move to it by themselves;")
	e.logf("the lost device and the other admin devices lose control and are added again. Act at once.")
	if !*yes {
		fmt.Fprint(e.log, "Type yes to become the main device: ")
		line, _ := bufio.NewReader(e.in).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			return errors.New("not done")
		}
	}
	dir := filepath.Clean(e.home.Dir)
	aside := dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
	res, err := e.ops.Takeover(ctx, aside)
	if err != nil {
		return err
	}
	var names []string
	for _, s := range res.Servers {
		names = append(names, s.Name)
	}
	e.logf("this device is now the main device of network %q, new id %s (was %s); servers moved: %s",
		res.ClusterName, res.ClusterID, res.OldClusterID, strings.Join(names, ", "))
	if res.OtherServers > 0 {
		e.logf("not moved (still in the old network): %s; recover them with \"kvn admin recover --host ...\" in this home,", strings.Join(res.Others, ", "))
		e.logf("or remove the ones lost for good with \"kvn server remove NAME\"")
	}
	e.logf("the previous admin data was moved to %s", aside)
	fmt.Fprintln(e.out, res.ClusterID)
	return nil
}
