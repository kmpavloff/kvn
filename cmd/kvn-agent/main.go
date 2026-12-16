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
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/peerapi"
	"kvn/internal/store"
	"kvn/internal/version"
	"kvn/internal/xray"
)

const defaultData = "/var/lib/kvn"

// Default client API, peer and admin-inside-VLESS listeners (next to the
// admin API on 7070).
const (
	DefaultClientAPIAddr = "127.0.0.1:7071"
	DefaultEnrollAPIAddr = "127.0.0.1:7072"
	DefaultPeerAPIAddr   = "127.0.0.1:7073"
	DefaultPeerProxyAddr = "127.0.0.1:7074"
)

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
	case "reroot":
		err = cmdReroot(os.Args[2:])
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
  reroot                move the node to a new cluster root key (root recovery):
                        reads {"root_key","records"} JSON on stdin, stops the
                        agent, backs up and rewrites its database, starts it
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

// cmdReroot replaces the node's root key and records (root recovery,
// docs/ARCHITECTURE.md 5.5). It needs write access to the database, so
// only root can run it. The agent is stopped meanwhile, so it cannot write
// the old records back; xray keeps serving.
func cmdReroot(args []string) error {
	fs := flag.NewFlagSet("reroot", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	unit := fs.String("unit", "kvn-agent.service", "systemd unit of the agent, stopped and started around the change (empty: none)")
	fs.Parse(args)
	var req agent.RerootRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	dbPath := filepath.Join(*data, "kvn.db")
	if _, err := os.Stat(dbPath); err != nil {
		return agent.ErrNotInitialized
	}
	systemctl := func(verb string) error {
		if *unit == "" {
			return nil
		}
		if out, err := exec.Command("systemctl", verb, *unit).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s %s: %w: %s", verb, *unit, err, out)
		}
		return nil
	}
	if err := systemctl("stop"); err != nil {
		return err
	}
	res, err := reroot(dbPath, req)
	if serr := systemctl("start"); serr != nil && err == nil {
		err = serr
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func reroot(dbPath string, req agent.RerootRequest) (*agent.Rerooted, error) {
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return agent.Reroot(st, dbPath+".pre-reroot-"+time.Now().UTC().Format("20060102T150405Z"), req)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	data := fs.String("data", defaultData, "state directory")
	listen := fs.String("listen", agentapi.DefaultAddr, "admin API listen address (loopback only)")
	clientListen := fs.String("client-api", DefaultClientAPIAddr, "client API listener for devices (loopback only; reached through xray)")
	enrollListen := fs.String("enroll-api", DefaultEnrollAPIAddr, "client API listener for the enrollment user (loopback only; reached through xray)")
	peerListen := fs.String("peer-api", DefaultPeerAPIAddr, "listener for neighbour nodes (loopback only; reached through xray as the peer user)")
	adminVLESS := fs.String("admin-vless-api", agentapi.DefaultVLESSAddr, "listener of the admin API inside VLESS, every request signed by an admin key (loopback only; reached through xray as the peer user; empty: none)")
	peerProxy := fs.String("peer-proxy", DefaultPeerProxyAddr, "xray HTTP proxy inbound the agent reaches its neighbours through (loopback only; empty: no exchange with neighbours)")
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

	for _, addr := range []string{*listen, *clientListen, *enrollListen, *peerListen} {
		if err := requireLoopback(addr); err != nil {
			return err
		}
	}
	if *adminVLESS != "" {
		if err := requireLoopback(*adminVLESS); err != nil {
			return err
		}
	}
	var peerTransport http.RoundTripper
	if *peerProxy != "" {
		if err := requireLoopback(*peerProxy); err != nil {
			return err
		}
		// One connection per call: a round is two calls every 30 s, and a
		// broken neighbour link must not leave a stale connection behind.
		peerTransport = &http.Transport{
			Proxy:                 http.ProxyURL(&url.URL{Scheme: "http", Host: *peerProxy}),
			DisableKeepAlives:     true,
			DisableCompression:    true,
			ResponseHeaderTimeout: peerapi.CallTimeout,
		}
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
		ClientAPIAddr:  *clientListen,
		EnrollAPIAddr:  *enrollListen,
		PeerAPIAddr:    *peerListen,
		PeerProxyAddr:  *peerProxy,
		AdminVLESSAddr: *adminVLESS,
		PeerTransport:  peerTransport,
		AgentVersion:   version.Version,
		PollInterval:   *poll,
		Log:            log,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The admin API, the two client API listeners, the peer listener
	// (separate muxes without admin methods; xray picks the listener by
	// VLESS user) and the admin API inside VLESS (admin signatures only).
	servers := []struct {
		name, addr string
		srv        *http.Server
	}{
		{"admin api", *listen, &http.Server{
			Handler:           a.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      60 * time.Second,
		}},
		{"client api", *clientListen, agent.NewClientServer(a.ClientHandler())},
		{"enroll api", *enrollListen, agent.NewClientServer(a.EnrollHandler())},
		{"peer api", *peerListen, agent.NewPeerServer(a.PeerHandler())},
	}
	if *adminVLESS != "" {
		servers = append(servers, struct {
			name, addr string
			srv        *http.Server
		}{"admin api inside vless", *adminVLESS, agent.NewAdminVLESSServer(a.AdminVLESSHandler())})
	}
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.addr)
		if err != nil {
			return err
		}
		go func() {
			if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error(s.name+" server", "err", err)
				stop()
			}
		}()
	}
	log.Info("kvn-agent started", "version", version.Version, "node", a.Identity().NodeID(),
		"listen", *listen, "client_api", *clientListen, "enroll_api", *enrollListen,
		"peer_api", *peerListen, "peer_proxy", *peerProxy, "admin_vless_api", *adminVLESS)
	err = a.Run(ctx)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.srv.Shutdown(shutdownCtx)
	}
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
