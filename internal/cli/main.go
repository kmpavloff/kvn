// Package cli is the admin CLI kvn: it initializes a cluster, provisions
// servers over SSH and manages clients and devices by signing records and
// sending them to the nodes (docs/ARCHITECTURE.md). The work is done by
// package adminops; this package parses arguments and prints results.
//
// Two builds run it: core/cmd/kvn (make build), with the admin channel
// inside VLESS (docs/M3.md, 7.7) through the embedded xray engine, and
// cmd/kvn in the root module, over SSH only (no xray linked; the root
// module's in-process tests use it).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/adminops"
	"kvn/internal/provision"
	"kvn/internal/version"
)

// Options configure a build of the CLI.
type Options struct {
	// Tunnel opens the admin channel inside VLESS; nil: SSH only.
	Tunnel adminops.Tunnel
	// Routing reads the network's routing lists as the admin writes them
	// (the app's syntax and presets); nil: plain ASCII only (routing.go).
	Routing RoutingSyntax
}

// Main runs the CLI with the process's arguments and exits.
func Main(opts Options) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, opts)
	stop()
	os.Exit(code)
}

const usageText = `usage: kvn [--home DIR] <command> [args]

The admin home (keys, known servers, local record copy) defaults to
$KVN_HOME or the user config dir + /kvn.

Everyday commands reach the servers inside VLESS (the admin API through
the VPN port, every request signed with the admin key) and fall back to
SSH; "server add", "server upgrade", uninstalling and "admin recover"
need SSH (root on the server). Each command's log says which way it went.

"server add" uploads xray-core to the server itself: the pinned release
archive is taken from $KVN_XRAY_CACHE (a directory with the release zips),
else from <home>/cache/xray/<version>/, else downloaded from GitHub into
that cache. Servers never download it.

commands:
  init [--name NAME]                       create the admin key and cluster
  cluster rename NAME                      rename the network (any admin); apps see the new name
                                           with their next profile refresh
  server add --host HOST [--user USER] [flags]
                                           provision a server over SSH as root or a sudo user
                                           (see "kvn server add -h")
  server list                              list known servers
  server status [NAME]                     show health, versions and the sync between servers
  server set NAME --status active|excluded|retiring [--force]
                                           excluded (alias disabled): not handed to clients, apps move off;
                                           retiring (alias draining): handed to clients as the last candidate
  server remove NAME [--compromised] [--keep-files] [--force]
                                           remove a server from the cluster (works when it is unreachable;
                                           uninstalls kvn from it if reachable); --compromised: it may have
                                           been broken into: drop what it signed, replace the node credential
  server upgrade NAME... | --all [--agent-dir DIR]
                                           upgrade the agents one by one, waiting for each to sync with
                                           its neighbours; stops at the first failure
  client add NAME [--quota 50GB] [--expires 2027-01-31] [--max-devices N]
  client set CLIENT [--quota ..] [--expires ..] [--max-devices ..]
  client list
  client pause|resume|revoke CLIENT
  device add CLIENT [--name NAME] [--type app|router|third-party] [--invite [--invite-ttl 72h]] [--qr]
                                           add a device; prints its vless:// links, or with --invite a
                                           one-time kvn:// link for the kvn app (no device credentials in it)
  device invite DEVICE [--ttl 72h] [--reset] [--qr]
                                           new invite link for a device that has not enrolled yet;
                                           --reset: also for an enrolled one (reinstall, new phone): the
                                           installation that enrolled stops working, traffic and limits stay
  device list [CLIENT]                     devices with access state and app enrollment
  device link DEVICE [--qr]
  device revoke DEVICE
  usage [--period YYYY-MM] [--json]
  routing show [--json]                    the network's routing rules (split tunnelling for every
                                           device) and the servers that do not hand them out yet
  routing mode all|except|only|none        the mode of devices that follow the network: everything
                                           through the VPN, all but the lists' "direct", only the
                                           lists' "through the VPN"; none: the network sets no mode
  routing add NAME --action direct|proxy (--preset ID | --url URL [--format F] | --file F [--format F] | --entry E ...)
                                           add a list: a preset of the app, a list the devices download
                                           through the VPN, or entries kept in the rules (2000 in all)
  routing remove NAME                      remove a list
  routing clear                            remove the network's rules (devices keep their own)
  admin recover --host HOST [--host HOST2 ...] [--user USER] [--identity FILE [--identity-passphrase-file F]] [--password-stdin]
                                           lost every admin key: move servers to a new root key made
                                           in this (empty) home, through root access to them; they
                                           become a new cluster, devices keep working; run again in
                                           the same home with --host for a server reached later
  admin list                               list admin keys with their device names and roles
  admin revoke KEY [--discard [--keep REF ...]] [--plan]
                                           revoke an admin key (needs the root key), re-signing what
                                           it signed (--discard: drop it, but keep the servers it changed,
                                           or exactly the REFs given, "none" for nothing; --plan: show what
                                           would happen); its server login is removed; it cannot be granted again
  admin pair [--name N] [--no-ssh] [--ttl 1h] [--qr]
                                           root key: a one-time admin invite (kvn://a/) for a second
                                           device: a co-owner with server login, or with --no-ssh a
                                           helper; --list: the open ones, --cancel ID: cancel one
  admin grant REQUEST [--name N] [--yes]   root key: check the new device's request (kvn://r/), show its
                                           fingerprint, confirm and grant it admin access
  admin join LINK [--name N] [--no-ssh]    new device: answer an admin invite with a request (text and
                                           QR code) and wait for the grant; --no-ssh: without server
                                           login; --resume: wait again, --cancel: forget the pending join
  admin rename KEY NAME                    root key: name an admin key's device
  admin takeover [--yes]                   co-owner whose main device is lost: become the main device
                                           (moves the servers to a new root key over SSH, no passwords)
  admin leave [--force]                    forget the admin role on this device (the home is set aside);
                                           --force for the root key
  version`

// env carries what every command needs. The work is done by package
// adminops; commands parse arguments and print results.
type env struct {
	home    *admin.Home
	ops     *adminops.Admin
	routing RoutingSyntax
	in      io.Reader
	out     io.Writer // results (links, IDs, tables)
	log     io.Writer // progress and diagnostics
}

func (e *env) logf(format string, a ...any) { fmt.Fprintf(e.log, format+"\n", a...) }

// reporter prints what adminops reports on the log stream.
type reporter struct{ e *env }

func (r reporter) Log(msg string)                { r.e.logf("%s", msg) }
func (r reporter) Step(ev provision.Event)       { printEvent(r.e, ev) }
func (r reporter) Download(string, int64, int64) {} // reported as step progress messages

// Run is the testable entry point: it returns the exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, opts Options) int {
	gfs := flag.NewFlagSet("kvn", flag.ContinueOnError)
	gfs.SetOutput(stderr)
	homeFlag := gfs.String("home", "", "admin home directory (default $KVN_HOME or user config dir)")
	gfs.Usage = func() { fmt.Fprintln(stderr, usageText) }
	if err := gfs.Parse(args); err != nil {
		return 2
	}
	rest := gfs.Args()
	if len(rest) == 0 {
		gfs.Usage()
		return 2
	}
	dir := *homeFlag
	if dir == "" {
		var err error
		if dir, err = admin.DefaultDir(); err != nil {
			fmt.Fprintln(stderr, "kvn:", err)
			return 1
		}
	}
	home := &admin.Home{Dir: dir}
	ops := adminops.New(home)
	ops.Tunnel = opts.Tunnel
	ops.Platform = adminlink.PlatformCLI
	e := &env{home: home, ops: ops, routing: opts.Routing, in: stdin, out: stdout, log: stderr}
	if e.routing == nil {
		e.routing = basicRouting{}
	}
	err := dispatch(adminops.WithReporter(ctx, reporter{e}), e, rest)
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ue), adminops.CodeOf(err) == adminops.CodeBadRequest:
		fmt.Fprintln(stderr, "kvn:", err)
		return 2
	default:
		fmt.Fprintln(stderr, "kvn:", err)
		return 1
	}
}

type usageError string

func (u usageError) Error() string { return string(u) }

func dispatch(ctx context.Context, e *env, args []string) error {
	cmd, rest := args[0], args[1:]
	sub := ""
	if len(rest) > 0 {
		sub = rest[0]
	}
	switch cmd {
	case "init":
		return cmdInit(e, rest)
	case "version":
		fmt.Fprintln(e.out, version.Version)
		return nil
	case "cluster":
		if sub == "rename" {
			return cmdClusterRename(ctx, e, rest[1:])
		}
	case "server":
		switch sub {
		case "add":
			return cmdServerAdd(ctx, e, rest[1:])
		case "list":
			return cmdServerList(ctx, e, rest[1:])
		case "status":
			return cmdServerStatus(ctx, e, rest[1:])
		case "set":
			return cmdServerSet(ctx, e, rest[1:])
		case "remove":
			return cmdServerRemove(ctx, e, rest[1:])
		case "upgrade":
			return cmdServerUpgrade(ctx, e, rest[1:])
		}
	case "client":
		switch sub {
		case "add":
			return cmdClientAdd(ctx, e, rest[1:])
		case "set":
			return cmdClientSet(ctx, e, rest[1:])
		case "list":
			return cmdClientList(ctx, e, rest[1:])
		case "pause", "resume", "revoke":
			return cmdClientStatus(ctx, e, sub, rest[1:])
		}
	case "device":
		switch sub {
		case "add":
			return cmdDeviceAdd(ctx, e, rest[1:])
		case "list":
			return cmdDeviceList(ctx, e, rest[1:])
		case "link":
			return cmdDeviceLink(ctx, e, rest[1:])
		case "invite":
			return cmdDeviceInvite(ctx, e, rest[1:])
		case "revoke":
			return cmdDeviceRevoke(ctx, e, rest[1:])
		}
	case "usage":
		return cmdUsage(ctx, e, rest)
	case "routing":
		if len(rest) > 0 {
			return cmdRouting(ctx, e, sub, rest[1:])
		}
	case "admin":
		switch sub {
		case "recover":
			return cmdAdminRecover(ctx, e, rest[1:])
		case "list":
			return cmdAdminList(ctx, e, rest[1:])
		case "revoke":
			return cmdAdminRevoke(ctx, e, rest[1:])
		case "pair":
			return cmdAdminPair(ctx, e, rest[1:])
		case "grant":
			return cmdAdminGrant(ctx, e, rest[1:])
		case "join":
			return cmdAdminJoin(ctx, e, rest[1:])
		case "rename":
			return cmdAdminRename(ctx, e, rest[1:])
		case "leave":
			return cmdAdminLeave(ctx, e, rest[1:])
		case "takeover":
			return cmdAdminTakeover(ctx, e, rest[1:])
		}
	}
	return usageError("unknown command: " + strings.Join(args, " ") + "\n" + usageText)
}

// parseFlags parses flags that may appear before or after positional
// arguments ("client add bob --quota 1GB" and "client add --quota 1GB bob").
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError(err.Error())
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.log)
	return fs
}

func cmdClusterRename(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "cluster rename")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("cluster rename NAME")
	}
	info, err := e.ops.ClusterRename(ctx, pos[0])
	if err != nil {
		return err
	}
	e.logf("the network is now %q", info.Name)
	return nil
}

func cmdInit(e *env, args []string) error {
	fs := newFlags(e, "init")
	name := fs.String("name", "kvn", "cluster name")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := e.ops.CreateCluster(context.Background(), *name)
	if err != nil {
		return err
	}
	e.logf("cluster %q created, id %s, home %s", cfg.Name, cfg.ID, e.home.Dir)
	e.logf("keep %s private: it holds the admin key", e.home.Dir)
	return nil
}
