package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/adminops"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/store"
	"kvn/internal/xray"
)

type nopXray struct{}

func (nopXray) Users(context.Context) ([]xray.User, error)                 { return nil, nil }
func (nopXray) AddUsers(context.Context, int, []xray.User) error           { return nil }
func (nopXray) RemoveUsers(context.Context, []string) error                { return nil }
func (nopXray) UserStats(context.Context) (map[string]xray.Traffic, error) { return nil, nil }
func (nopXray) Uptime(context.Context) (int64, error)                      { return 1, nil }

// syncBuffer is a bytes.Buffer safe to read while a command writes it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// vlessNodes starts agents of the cluster of home (nodes in its records, a
// peering record; none in its server list) and returns a fake tunnel to
// their admin listeners inside VLESS, as core/cmd/kvn has with xray.
func vlessNodes(t *testing.T, home string, names ...string) adminops.Tunnel {
	t.Helper()
	h := &admin.Home{Dir: home}
	root, _ := h.RootKey()
	priv, _ := h.AdminKey()
	rep, _ := h.Replica()
	peer := model.NewUUID()
	if _, err := admin.Sign(rep, priv, model.KindPeering, rep.ClusterID(), model.Peering{VLESSUUID: peer}, false); err != nil {
		t.Fatal(err)
	}
	addrs := map[string]string{}
	var agents []*agent.Agent
	for i, name := range names {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(dir, "kvn.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		id, err := agent.Init(st, root)
		if err != nil {
			t.Fatal(err)
		}
		ag, err := agent.New(agent.Options{Store: st, XrayAPI: nopXray{}, RestartXray: func(context.Context) error { return nil },
			XrayConfigPath: filepath.Join(dir, "xray.json"), XrayConfigGID: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := id.Public()
		if _, err := admin.Sign(rep, priv, model.KindNode, id.NodeID(), model.Node{Name: name, Address: "198.51.100.1",
			NodeKey: pub.NodeKey, Status: model.NodeActive, VLESS: &model.VLESS{Port: 443 + i, SNI: "www.example.com",
				Dest: "www.example.com:443", PublicKey: pub.RealityPublicKey, ShortIDs: []string{"0123456789abcdef"}}}, false); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(ag.AdminVLESSHandler())
		t.Cleanup(srv.Close)
		addrs[id.NodeID()] = srv.Listener.Addr().String()
		agents = append(agents, ag)
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	for _, ag := range agents {
		if resp := ag.Apply(rep.Records()); len(resp.Rejected) > 0 {
			t.Fatalf("rejected: %+v", resp.Rejected)
		}
	}
	return func(ctx context.Context, ep adminops.VLESSEndpoint) (func(context.Context, string, string) (net.Conn, error), func(), error) {
		addr, ok := addrs[ep.NodeID]
		if !ok || ep.UUID != peer {
			return nil, nil, errors.New("vless: user not accepted")
		}
		return func(ctx context.Context, network, to string) (net.Conn, error) {
			if to != agentapi.AdminServiceAddr {
				return nil, errors.New("dialed " + to)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}, func() {}, nil
	}
}

// The second admin device with the CLI (docs/ADMINS.md, 3.4, CLI to CLI):
// pair on the root's home, join on an empty one, grant after the
// confirmation; the new home manages the network inside VLESS.
func TestAdminPairJoinGrant(t *testing.T) {
	homeA, homeB := t.TempDir(), t.TempDir()
	if _, e, code := kvn(t, homeA, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	opts := Options{Tunnel: vlessNodes(t, homeA, "vps1", "vps2")}
	cli := func(home, stdin string, args ...string) (string, string, int) {
		t.Helper()
		var out, errb bytes.Buffer
		code := Run(context.Background(), append([]string{"--home", home}, args...), strings.NewReader(stdin), &out, &errb, opts)
		return out.String(), errb.String(), code
	}

	out, e, code := cli(homeA, "", "admin", "pair", "--name", "Mac", "--qr")
	if code != 0 {
		t.Fatalf("pair: %s", e)
	}
	link := strings.SplitN(out, "\n", 2)[0]
	if !strings.HasPrefix(link, adminlink.InvitePrefix) || !(strings.Contains(e, "(servers vps1, vps2)") || strings.Contains(e, "(servers vps2, vps1)")) || strings.Contains(e, link) {
		t.Fatalf("pair:\n%s\n%s", out, e)
	}
	if out, _, _ := cli(homeA, "", "admin", "pair", "--list"); !strings.Contains(out, "Mac") {
		t.Fatalf("pair --list:\n%s", out)
	}

	// The SSH-only build cannot join.
	if _, e, code := kvn(t, t.TempDir(), "", "admin", "join", link); code == 0 || !strings.Contains(e, "inside VLESS") {
		t.Fatalf("join over SSH only: %d %s", code, e)
	}

	// The join waits in the background until the grant.
	var jout, jerr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- Run(context.Background(), []string{"--home", homeB, "admin", "join", link}, strings.NewReader(""), &jout, &jerr, opts)
	}()
	var req string
	for deadline := time.Now().Add(10 * time.Second); req == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if first, _, ok := strings.Cut(jout.String(), "\n"); ok {
			req = first
		}
	}
	if !strings.HasPrefix(req, adminlink.RequestPrefix) {
		t.Fatalf("no request printed:\n%s\n%s", jout.String(), jerr.String())
	}
	if !strings.Contains(jerr.String(), `network "fam"`) || !strings.Contains(jerr.String(), `this device "Mac"`) {
		t.Fatalf("join log:\n%s", jerr.String())
	}

	// Not confirmed: nothing granted.
	if _, e, code := cli(homeA, "no\n", "admin", "grant", req); code == 0 || !strings.Contains(e, "not granted") {
		t.Fatalf("grant without yes: %d %s", code, e)
	}
	fp := ""
	if i := strings.Index(jerr.String(), "fingerprint of this device: "); i >= 0 {
		fp = jerr.String()[i+len("fingerprint of this device: "):][:19]
	}
	out, e, code = cli(homeA, "yes\n", "admin", "grant", req)
	if code != 0 || fp == "" || !strings.Contains(e, "Fingerprint: "+fp) || !strings.Contains(e, `New admin device: "Mac", cli`) {
		t.Fatalf("grant (%d):\n%s\nfingerprint %q", code, e, fp)
	}
	key := strings.TrimSpace(out)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("join: %s", jerr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the join did not end")
	}
	if !strings.HasSuffix(jout.String(), key+"\n") || !strings.Contains(jerr.String(), "keep the disk encrypted") {
		t.Fatalf("join result:\n%s\n%s", jout.String(), jerr.String())
	}

	// The second use of the request; the new home at work.
	if _, e, code := cli(homeA, "", "admin", "grant", "--yes", req); code == 0 || !strings.Contains(e, "used already") {
		t.Fatalf("second grant: %s", e)
	}
	if _, e, code := cli(homeB, "", "client", "add", "bob"); code != 0 || !strings.Contains(e, "connected: vps1 inside VLESS, vps2 inside VLESS") {
		t.Fatalf("client add on the new home: %s", e)
	}
	if out, _, _ := cli(homeA, "", "client", "list"); !strings.Contains(out, "bob") {
		t.Fatalf("the root does not see bob:\n%s", out)
	}
	if _, e, code := cli(homeA, "", "admin", "rename", key, "MacBook"); code != 0 {
		t.Fatal(e)
	}
	out, _, _ = cli(homeB, "", "admin", "list")
	if !strings.Contains(out, key+"  co-owner  active  MacBook  cli") || !strings.Contains(out, "<- this home") {
		t.Fatalf("admin list on the new home:\n%s", out)
	}
	if _, e, code := cli(homeB, "", "admin", "pair"); code == 0 || !strings.Contains(e, "root key") {
		t.Fatalf("pair on the new home: %s", e)
	}
	// The plan of a revocation with discard: bob, added by the new device,
	// would go unless kept.
	if out, e, code := cli(homeA, "", "admin", "revoke", key, "--discard", "--plan"); code != 0 || !strings.Contains(out, "people") ||
		!strings.Contains(out, "bob") || !strings.Contains(out, "drop (--keep)") {
		t.Fatalf("revoke --plan (%d):\n%s\n%s", code, out, e)
	}
	if _, e, code := cli(homeA, "", "admin", "revoke", key, "--keep", "x"); code != 2 {
		t.Fatalf("--keep without --discard: %d %s", code, e)
	}
	// Take over: not by the root; the co-owner is asked first.
	if _, e, code := cli(homeA, "", "admin", "takeover", "--yes"); code == 0 || !strings.Contains(e, "root key already") {
		t.Fatalf("takeover by the root: %s", e)
	}
	if _, e, code := cli(homeB, "no\n", "admin", "takeover"); code == 0 || !strings.Contains(e, "not done") || !strings.Contains(e, "Act at once") {
		t.Fatalf("takeover not confirmed: %s", e)
	}

	// leave: the new home is set aside; the root's only with --force.
	if _, e, code := cli(homeB, "", "admin", "leave"); code != 0 || !strings.Contains(e, ".previous-") {
		t.Fatalf("leave: %s", e)
	}
	if (&admin.Home{Dir: homeB}).Initialized() {
		t.Fatal("still initialized after leave")
	}
	if _, e, code := cli(homeA, "", "admin", "leave"); code != 2 || !strings.Contains(e, "root key") {
		t.Fatalf("root leave: %d %s", code, e)
	}

	// join --cancel and --resume without a pending join.
	if _, e, code := cli(t.TempDir(), "", "admin", "join", "--resume"); code == 0 || !strings.Contains(e, "not joining") {
		t.Fatalf("resume: %s", e)
	}
	if _, e, code := cli(t.TempDir(), "", "admin", "join", "--cancel"); code == 0 || !strings.Contains(e, "not joining") {
		t.Fatalf("cancel: %s", e)
	}
}
