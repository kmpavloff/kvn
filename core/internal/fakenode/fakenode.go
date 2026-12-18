// Package fakenode runs a kvn node in-process for tests of the app core:
// the real agent (records, trust rules, policy, usage, enrollment and the
// client API) over a fake xray, its admin API on a local HTTP server, a
// fake provisioner standing in for the SSH steps of "server add", and a
// fake tunnel standing in for VLESS + Reality: a credential gets through
// only while the agent has it loaded, and the enrollment user reaches only
// the enrollment API, as with the node's real xray routing. Cluster routes
// the tunnels of several nodes; a node can be taken down.
//
// Only tests import it (it links the agent and SQLite).
package fakenode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/core/profile"
	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/xray"
)

// TB is the part of testing.TB the node needs.
type TB interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
	TempDir() string
}

// Xray is the fake xray: it keeps the users the agent loads and traffic
// counters the test adds.
type Xray struct {
	mu      sync.Mutex
	path    string
	users   map[string]string // email -> uuid
	traffic map[string]xray.Traffic
	start   time.Time
}

func (f *Xray) restart(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users, f.start = map[string]string{}, time.Now()
	f.traffic = map[string]xray.Traffic{}
	b, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	var cfg struct {
		Inbounds []struct {
			Settings struct{ Clients []struct{ ID, Email string } }
		}
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	for _, in := range cfg.Inbounds {
		for _, c := range in.Settings.Clients {
			f.users[c.Email] = c.ID
		}
	}
	return nil
}

func (f *Xray) Users(context.Context) ([]xray.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []xray.User
	for e, id := range f.users {
		out = append(out, xray.User{Email: e, UUID: id})
	}
	return out, nil
}

func (f *Xray) AddUsers(_ context.Context, _ int, us []xray.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range us {
		f.users[u.Email] = u.UUID
	}
	return nil
}

func (f *Xray) RemoveUsers(_ context.Context, emails []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range emails {
		delete(f.users, e)
	}
	return nil
}

func (f *Xray) UserStats(context.Context) (map[string]xray.Traffic, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]xray.Traffic{}
	for e, t := range f.traffic {
		out[e] = t
	}
	return out, nil
}

func (f *Xray) Uptime(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(time.Since(f.start)/time.Second) + 1, nil
}

// AddTraffic counts bytes for a device (its xray email is its ID).
func (f *Xray) AddTraffic(device string, up, down uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.traffic[device]
	t.Up += up
	t.Down += down
	f.traffic[device] = t
}

// Loaded reports whether a device's credential is in xray.
func (f *Xray) Loaded(device string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.users[device]
	return ok
}

func (f *Xray) emailOf(uuid string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for e, id := range f.users {
		if id == uuid {
			return e, true
		}
	}
	return "", false
}

// Node is an in-process node. It is provisioned (its agent created) by
// Provision, as "server add" would do over SSH.
type Node struct {
	t       TB
	dir     string
	Xray    *Xray
	HostKey ssh.PublicKey

	// Block makes Provision wait after its first step until the context
	// ends (to test long operations and cancellation).
	Block bool
	// Started is closed when a blocked Provision is waiting.
	Started chan struct{}
	// Internet, if set, carries a device tunnel's connections to other
	// addresses than the client API (the node's way out; set before the
	// tunnels open).
	Internet func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	agent  *agent.Agent
	api    *httptest.Server
	cancel context.CancelFunc
	down   bool
	// Tunnels counts the tunnels opened per credential class.
	tunnels map[string]int
}

// New returns a node that is not provisioned yet.
func New(t TB) *Node {
	dir := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewPublicKey(pub)
	n := &Node{t: t, dir: dir, HostKey: hk, Started: make(chan struct{}), tunnels: map[string]int{},
		Xray: &Xray{path: filepath.Join(dir, "xray.json"), users: map[string]string{}, traffic: map[string]xray.Traffic{}, start: time.Now()}}
	t.Cleanup(n.stop)
	return n
}

func (n *Node) stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel != nil {
		n.cancel()
		n.cancel = nil
	}
	if n.api != nil {
		n.api.Close()
	}
}

// Agent returns the node's agent (nil before Provision).
func (n *Node) Agent() *agent.Agent {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.agent
}

// Tick polls traffic and reconciles once, as the agent's loop does every
// poll interval.
func (n *Node) Tick() { n.Agent().Tick(context.Background()) }

// Start creates the agent with root as its trust anchor, without the
// provisioning steps (for tests that sign the records themselves).
func (n *Node) Start(root ed25519.PublicKey) agentapi.Public {
	n.t.Helper()
	id, err := n.start(root)
	if err != nil {
		n.t.Fatal(err)
	}
	return id
}

// Apply hands records to the agent, as the admin's push does, and
// reconciles; a rejected record fails the test.
func (n *Node) Apply(recs ...state.Record) {
	n.t.Helper()
	if resp := n.Agent().Apply(recs); len(resp.Rejected) > 0 {
		n.t.Fatalf("rejected: %+v", resp.Rejected)
	}
	n.Tick()
}

// SetDown makes the node unreachable (true) or reachable again: its
// tunnels and admin connections are refused, as for a stopped VPS.
func (n *Node) SetDown(down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down = down
}

// Steps are the step IDs Provision reports, in order.
var Steps = []string{"connect", "os", "agent", "init", "records", "self-check"}

// Provision stands in for provision.Run: it checks the host key with the
// config's callback, loads the agent binary, creates the agent with the
// cluster root key, pushes the records the config returns and reports
// steps like the real provisioner.
func (n *Node) Provision(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
	emit := func(ev provision.Event) {
		if cfg.Progress != nil {
			cfg.Progress(ev)
		}
	}
	step := func(id, title string, fn func() (string, error)) error {
		emit(provision.Event{Step: id, Title: title, Status: provision.Running})
		msg, err := fn()
		if err != nil {
			emit(provision.Event{Step: id, Title: title, Status: provision.Failed, Message: err.Error()})
			return fmt.Errorf("%s: %w", id, err)
		}
		emit(provision.Event{Step: id, Title: title, Status: provision.Done, Message: msg})
		return nil
	}
	var id agentapi.Public
	var recordsPushed int
	err := func() error {
		if err := step("connect", "Connect over SSH", func() (string, error) {
			if err := cfg.HostKey(cfg.Target.Addr(), &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, n.HostKey); err != nil {
				return "", err
			}
			if n.Block {
				close(n.Started)
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "connected to " + cfg.Target.Addr() + " as " + cfg.Target.User, nil
		}); err != nil {
			return err
		}
		if err := step("os", "Check OS, architecture and ports", func() (string, error) { return "Debian 12, arm64", nil }); err != nil {
			return err
		}
		if err := step("agent", "Install kvn-agent", func() (string, error) {
			b, err := cfg.AgentBinary("arm64")
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d bytes", len(b)), nil
		}); err != nil {
			return err
		}
		if err := step("init", "Generate node keys", func() (string, error) {
			var err error
			id, err = n.start(cfg.RootKey)
			return "node " + id.NodeID, err
		}); err != nil {
			return err
		}
		if err := step("records", "Push signed cluster records", func() (string, error) {
			recs, err := cfg.Records(id)
			if err != nil {
				return "", err
			}
			resp := n.Agent().Apply(recs)
			if len(resp.Rejected) > 0 {
				return "", fmt.Errorf("rejected: %+v", resp.Rejected)
			}
			recordsPushed = len(recs)
			n.Tick()
			return fmt.Sprintf("%d records", recordsPushed), nil
		}); err != nil {
			return err
		}
		return step("self-check", "Self-check", func() (string, error) { return "ok", nil })
	}()
	if err != nil {
		return nil, err
	}
	return &provision.Result{Identity: id, OS: "Debian 12", Arch: "arm64"}, nil
}

// start creates (or reopens) the agent with root as its trust anchor.
func (n *Node) start(root ed25519.PublicKey) (agentapi.Public, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.agent != nil {
		return n.agent.Identity().Public()
	}
	st, err := store.Open(filepath.Join(n.dir, "kvn.db"))
	if err != nil {
		return agentapi.Public{}, err
	}
	if _, err := agent.Init(st, root); err != nil {
		st.Close()
		return agentapi.Public{}, err
	}
	a, err := agent.New(agent.Options{Store: st, XrayAPI: n.Xray, RestartXray: n.Xray.restart,
		XrayConfigPath: n.Xray.path, XrayConfigGID: -1, XrayAPIAddr: "127.0.0.1:10085",
		ClientAPIAddr: "127.0.0.1:7071", EnrollAPIAddr: "127.0.0.1:7072",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RestartMinInterval: time.Nanosecond, APIReadyTimeout: time.Second,
		PollInterval: 50 * time.Millisecond})
	if err != nil {
		st.Close()
		return agentapi.Public{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	n.agent = a
	n.api = httptest.NewServer(a.Handler())
	n.cancel = func() { cancel(); <-done; st.Close() }
	return a.Identity().Public()
}

// Reroot moves the node to a new root key with its records re-signed
// (recs), as "kvn-agent reroot" does, and restarts its agent.
func (n *Node) Reroot(root ed25519.PublicKey, recs []state.Record) {
	n.t.Helper()
	n.stop()
	n.mu.Lock()
	n.agent, n.api = nil, nil
	n.mu.Unlock()
	st, err := store.Open(filepath.Join(n.dir, "kvn.db"))
	if err != nil {
		n.t.Fatal(err)
	}
	_, err = agent.Reroot(st, filepath.Join(n.dir, fmt.Sprintf("backup-%d.db", time.Now().UnixNano())), agent.RerootRequest{RootKey: root, Records: recs})
	st.Close()
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := n.start(root); err != nil {
		n.t.Fatal(err)
	}
	n.Tick()
}

// Connect stands in for the SSH connection to a provisioned node.
func (n *Node) Connect(ctx context.Context, srv admin.Server) (*adminops.Session, error) {
	n.mu.Lock()
	api, down := n.api, n.down
	n.mu.Unlock()
	if api == nil || down {
		return nil, errors.New(srv.Name + ": connection refused")
	}
	addr := api.Listener.Addr().String()
	return &adminops.Session{Server: srv, API: agentapi.NewClient("", func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})}, nil
}

// Tunnels returns how many client API tunnels were opened per class
// ("device", "enroll", "refused", "down").
func (n *Node) Tunnels() map[string]int {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string]int{}
	for k, v := range n.tunnels {
		out[k] = v
	}
	return out
}

// Tunnel stands in for the engine tunnel of package client (see
// client.SetTunnel).
func (n *Node) Tunnel(profileJSON string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return nil, nil, err
	}
	a := n.Agent()
	email, ok := n.Xray.emailOf(p.Servers[0].VLESS.UUID)
	n.mu.Lock()
	defer n.mu.Unlock()
	var handler http.Handler
	switch {
	case n.down:
		n.tunnels["down"]++
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}, func() {}, nil
	case a == nil || !ok || email == model.PeerUserID:
		// The peer user reaches only the peer listener (not faked here).
		n.tunnels["refused"]++
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection closed by server (unknown VLESS user)")
		}, func() {}, nil
	case email == model.EnrollmentUserID:
		n.tunnels["enroll"]++
		handler = a.EnrollHandler()
	default:
		n.tunnels["device"]++
		handler = a.ClientHandler()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != clientapi.ServiceHost {
			http.Error(w, "blocked", http.StatusBadGateway)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	}))
	internet := n.Internet
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != clientapi.ServiceAddr {
			if internet != nil && email != model.EnrollmentUserID {
				return internet(ctx, network, addr)
			}
			return nil, errors.New("blocked")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	return dial, srv.Close, nil
}

// Cluster routes tunnels to several nodes: a profile's server reaches the
// node with its Reality public key, as the network would route by
// address.
type Cluster struct {
	mu       sync.Mutex
	nodes    []*Node
	redirect map[*Node]*Node
}

// NewCluster routes tunnels to nodes (started, see Start or Provision).
func NewCluster(nodes ...*Node) *Cluster {
	return &Cluster{nodes: nodes, redirect: map[*Node]*Node{}}
}

// Redirect makes tunnels meant for from reach to instead (the address now
// points at another node); to nil undoes it.
func (c *Cluster) Redirect(from, to *Node) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if to == nil {
		delete(c.redirect, from)
		return
	}
	c.redirect[from] = to
}

// Tunnel stands in for the engine tunnel of package client (see
// client.SetTunnel) for a cluster of nodes.
func (c *Cluster) Tunnel(profileJSON string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return nil, nil, err
	}
	key := p.Servers[0].VLESS.PublicKey
	c.mu.Lock()
	var target *Node
	for _, n := range c.nodes {
		if a := n.Agent(); a != nil {
			if id, err := a.Identity().Public(); err == nil && id.RealityPublicKey == key {
				target = n
				break
			}
		}
	}
	if to, ok := c.redirect[target]; ok && target != nil {
		target = to
	}
	c.mu.Unlock()
	if target == nil {
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no route to the server")
		}, func() {}, nil
	}
	return target.Tunnel(profileJSON)
}

// AdminTunnel stands in for the admin channel inside VLESS
// (adminops.Tunnel) to the cluster's nodes: the node with the endpoint's
// Reality key takes the peer user's credential of its current peering
// record and reaches its admin listener inside VLESS (signed requests,
// checked by the real agent); a node that is down refuses.
func (c *Cluster) AdminTunnel(ctx context.Context, ep adminops.VLESSEndpoint) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	c.mu.Lock()
	var target *Node
	var a *agent.Agent
	for _, n := range c.nodes {
		if ag := n.Agent(); ag != nil {
			if id, err := ag.Identity().Public(); err == nil && id.RealityPublicKey == ep.PublicKey {
				target, a = n, ag
				break
			}
		}
	}
	c.mu.Unlock()
	if target == nil {
		return nil, nil, errors.New("no route to the server")
	}
	target.mu.Lock()
	down := target.down
	target.mu.Unlock()
	if down {
		return nil, nil, errors.New("reality handshake: connection refused")
	}
	if v, _ := model.NewView(a.Replica()); v.Peering == nil || v.Peering.VLESSUUID != ep.UUID {
		return nil, nil, errors.New("vless: user not accepted")
	}
	srv := httptest.NewServer(a.AdminVLESSHandler())
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != agentapi.AdminServiceAddr {
			return nil, errors.New("blocked")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	return dial, srv.Close, nil
}
