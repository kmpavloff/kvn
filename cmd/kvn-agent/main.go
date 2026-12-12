// Command kvn-agent is the node daemon: it holds the signed cluster state,
// drives xray-core and meters traffic. See docs/ARCHITECTURE.md.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/version"
	"kvn/internal/xray"
)

const defaultData = "/var/lib/kvn"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "identity":
		err = cmdIdentity(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "recover-admin":
		err = cmdRecoverAdmin(os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if errors.Is(err, agent.ErrNotInitialized) {
		fmt.Fprintln(os.Stderr, "kvn-agent:", err)
		os.Exit(3)
	}
	if errors.Is(err, agent.ErrOtherCluster) {
		fmt.Fprintln(os.Stderr, "kvn-agent:", err)
		os.Exit(4)
	}
	if errors.Is(err, model.ErrRootRecoveryDisabled) {
		fmt.Fprintln(os.Stderr, "kvn-agent:", err)
		os.Exit(5)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kvn-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: kvn-agent <command> [flags]

commands:
  init --root-key B64   initialize the node for a cluster (idempotent), print identity
  identity              print the node identity (exit 3 if not initialized)
  run                   run the daemon
  recover-admin --key B64
                        add an admin key through this node (root recovery,
                        exit 5 if the cluster settings forbid it)
  version               print the version`)
	os.Exit(2)
}

func openStore(dir string) (*store.Store, error) {
	return store.Open(filepath.Join(dir, "kvn.db"))
}

func printIdentity(id *agent.Identity) error {
	pub, err := id.Public()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(pub)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	rootB64 := fs.String("root-key", "", "cluster root admin public key (base64)")
	fs.Parse(args)
	root, err := base64.StdEncoding.DecodeString(*rootB64)
	if err != nil || len(root) != ed25519.PublicKeySize {
		return errors.New("--root-key must be a base64 Ed25519 public key")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	id, err := agent.Init(st, root)
	if err != nil {
		return err
	}
	return printIdentity(id)
}

func cmdIdentity(args []string) error {
	fs := flag.NewFlagSet("identity", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	fs.Parse(args)
	if _, err := os.Stat(filepath.Join(*data, "kvn.db")); err != nil {
		return agent.ErrNotInitialized
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	id, err := agent.LoadIdentity(st)
	if err != nil {
		return err
	}
	return printIdentity(id)
}

// cmdRecoverAdmin adds an admin key vouched for by this node. It needs
// the node key, so only root can run it. The record goes to the running
// agent like any signed record; if the agent is down it is stored and
// verified when the agent starts.
func cmdRecoverAdmin(args []string) error {
	fs := flag.NewFlagSet("recover-admin", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	keyB64 := fs.String("key", "", "new admin public key (base64)")
	listen := fs.String("listen", agentapi.DefaultAddr, "address of the running agent's API")
	fs.Parse(args)
	pub, err := base64.StdEncoding.DecodeString(*keyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("--key must be a base64 Ed25519 public key")
	}
	if err := requireLoopback(*listen); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(*data, "kvn.db")); err != nil {
		return agent.ErrNotInitialized
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	rec, err := agent.RecoverAdmin(st, pub)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var d net.Dialer
	resp, err := agentapi.NewClient(*listen, d.DialContext).Apply(ctx, agentapi.ApplyRequest{Records: []state.Record{rec.Record}})
	var opErr *net.OpError
	switch {
	case errors.As(err, &opErr) && opErr.Op == "dial":
		// Agent not running: store the record; the agent verifies it
		// against the same rules when it starts.
		if err := st.SaveRecords([]state.Record{rec.Record}); err != nil {
			return err
		}
	case err != nil:
		return err
	case len(resp.Rejected) > 0:
		msg := resp.Rejected[0].Error
		if strings.Contains(msg, model.ErrRootRecoveryDisabled.Error()) {
			return fmt.Errorf("%w (agent: %s)", model.ErrRootRecoveryDisabled, msg)
		}
		return fmt.Errorf("agent rejected the admin record: %s", msg)
	}
	return json.NewEncoder(os.Stdout).Encode(rec)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	listen := fs.String("listen", agentapi.DefaultAddr, "API listen address (loopback only)")
	xrayBin := fs.String("xray-bin", "/usr/local/lib/kvn/xray", "xray binary")
	xrayConfig := fs.String("xray-config", "/etc/kvn/xray.json", "xray config file written by the agent")
	xrayAPI := fs.String("xray-api", "127.0.0.1:10085", "xray API address (loopback)")
	xrayUnit := fs.String("xray-unit", "kvn-xray.service", "systemd unit running xray")
	xrayGroup := fs.String("xray-group", "kvn-xray", "group allowed to read the xray config (empty: none)")
	poll := fs.Duration("poll", 10*time.Second, "traffic poll interval")
	debug := fs.Bool("debug", false, "debug logging")
	fs.Parse(args)

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if err := requireLoopback(*listen); err != nil {
		return err
	}
	if err := requireLoopback(*xrayAPI); err != nil {
		return err
	}
	gid := -1
	if *xrayGroup != "" {
		g, err := user.LookupGroup(*xrayGroup)
		if err != nil {
			return fmt.Errorf("xray group: %w", err)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	tmp := filepath.Join(*data, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()

	unit := *xrayUnit
	a, err := agent.New(agent.Options{
		Store:   st,
		XrayAPI: &xray.CLI{Bin: *xrayBin, Server: *xrayAPI, TmpDir: tmp},
		RestartXray: func(ctx context.Context) error {
			out, err := exec.CommandContext(ctx, "systemctl", "restart", unit).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		},
		XrayVersion: func(ctx context.Context) string {
			v, _ := xray.Version(ctx, *xrayBin)
			return v
		},
		XrayConfigPath: *xrayConfig,
		XrayConfigGID:  gid,
		XrayAPIAddr:    *xrayAPI,
		AgentVersion:   version.Version,
		PollInterval:   *poll,
		Log:            log,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("api server", "err", err)
			stop()
		}
	}()
	log.Info("kvn-agent started", "version", version.Version, "node", a.Identity().NodeID(), "listen", *listen)
	err = a.Run(ctx)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s: only loopback addresses are allowed", addr)
	}
	return nil
}
