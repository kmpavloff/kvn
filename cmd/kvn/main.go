// Command kvn is the admin CLI: it initializes a cluster, provisions
// servers over SSH and manages clients and devices by signing records and
// sending them to the nodes. See docs/ARCHITECTURE.md.
package main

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
	"kvn/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const usageText = `usage: kvn [--home DIR] <command> [args]

The admin home (keys, known servers, local record copy) defaults to
$KVN_HOME or the user config dir + /kvn.

commands:
  init [--name NAME]                       create the admin key and cluster
  server add --host HOST [--user USER] [flags]
                                           provision a server over SSH as root or a sudo user
                                           (see "kvn server add -h")
  server list                              list known servers
  server status [NAME]                     show health and versions
  server remove NAME [--uninstall]         remove a server from the cluster
  client add NAME [--quota 50GB] [--expires 2027-01-31] [--max-devices N]
  client set CLIENT [--quota ..] [--expires ..] [--max-devices ..]
  client list
  client pause|resume|revoke CLIENT
  device add CLIENT [--name NAME] [--type app|router|third-party] [--qr]
  device list [CLIENT]
  device link DEVICE [--qr]
  device revoke DEVICE
  usage [--period YYYY-MM] [--json]
  admin recover --host HOST [--user USER] [--identity FILE] [--password-stdin]
                                           make this (empty) home an admin of an existing cluster
                                           through root access to one of its servers (lost admin key)
  admin list                               list admin keys and the root recovery setting
  admin revoke KEY                         revoke an admin key (not the root key)
  admin root-recovery enable|disable [--drop-recovered]
                                           allow or forbid adding admin keys through root on a server
  version`

// env carries what every command needs.
type env struct {
	home *admin.Home
	in   io.Reader
	out  io.Writer // results (links, IDs, tables)
	log  io.Writer // progress and diagnostics
}

func (e *env) logf(format string, a ...any) { fmt.Fprintf(e.log, format+"\n", a...) }

// run is the testable entry point.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
	e := &env{home: &admin.Home{Dir: dir}, in: stdin, out: stdout, log: stderr}
	err := dispatch(ctx, e, rest)
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ue):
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
	case "server":
		switch sub {
		case "add":
			return cmdServerAdd(ctx, e, rest[1:])
		case "list":
			return cmdServerList(ctx, e, rest[1:])
		case "status":
			return cmdServerStatus(ctx, e, rest[1:])
		case "remove":
			return cmdServerRemove(ctx, e, rest[1:])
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
		case "revoke":
			return cmdDeviceRevoke(ctx, e, rest[1:])
		}
	case "usage":
		return cmdUsage(ctx, e, rest)
	case "admin":
		switch sub {
		case "recover":
			return cmdAdminRecover(ctx, e, rest[1:])
		case "list":
			return cmdAdminList(ctx, e, rest[1:])
		case "revoke":
			return cmdAdminRevoke(ctx, e, rest[1:])
		case "root-recovery":
			return cmdAdminRootRecovery(ctx, e, rest[1:])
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

func cmdInit(e *env, args []string) error {
	fs := newFlags(e, "init")
	name := fs.String("name", "kvn", "cluster name")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := e.home.Init(*name)
	if err != nil {
		return err
	}
	e.logf("cluster %q created, id %s, home %s", cfg.ClusterName, cfg.ClusterID, e.home.Dir)
	e.logf("keep %s private: it holds the admin key", e.home.Dir)
	return nil
}
