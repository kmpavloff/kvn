package admintunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/blackhole" // the node's config, test only
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"

	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/store"
	"kvn/internal/xray"
)

type nopXray struct{}

func (nopXray) Users(context.Context) ([]xray.User, error)                 { return nil, nil }
func (nopXray) AddUsers(context.Context, int, []xray.User) error           { return nil }
func (nopXray) RemoveUsers(context.Context, []string) error                { return nil }
func (nopXray) UserStats(context.Context) (map[string]xray.Traffic, error) { return nil, nil }
func (nopXray) Uptime(context.Context) (int64, error)                      { return 1, nil }

type logs struct {
	mu sync.Mutex
	b  []string
}

func (l *logs) Log(m string)                  { l.mu.Lock(); l.b = append(l.b, m); l.mu.Unlock() }
func (l *logs) Step(provision.Event)          {}
func (l *logs) Download(string, int64, int64) {}
func (l *logs) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.Join(l.b, "\n")
	l.b = nil
	return s
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// The whole admin path inside VLESS, in-process: adminops with this
// tunnel (the embedded engine), a node's xray-core running the config
// the agent renders (Reality, the peer user and the routing of
// docs/M3.md 7.7), and a real agent behind its admin listener inside
// VLESS. SSH is never there: everyday commands work; a device credential
// does not reach the admin listener.
func TestAdminInsideVLESS(t *testing.T) {
	ctx := context.Background()
	lg := &logs{}
	ctx = adminops.WithReporter(ctx, lg)

	h := &admin.Home{Dir: t.TempDir()}
	a := adminops.New(h)
	if _, err := a.CreateCluster(ctx, "it"); err != nil {
		t.Fatal(err)
	}
	root, _ := h.RootKey()
	priv, _ := h.AdminKey()
	rep, _ := h.Replica()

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
		XrayConfigPath: filepath.Join(dir, "xray.json"), XrayConfigGID: -1, AgentVersion: "test", AdminVLESSAddr: "127.0.0.1:7075",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	adminSrv := httptest.NewServer(ag.AdminVLESSHandler())
	t.Cleanup(adminSrv.Close)
	loopback := httptest.NewServer(ag.Handler()) // the unauthenticated admin API
	t.Cleanup(loopback.Close)

	// Reality target: a local TLS 1.3 site.
	tl := listen(t)
	go func() {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.Listener = tl
		srv.StartTLS()
	}()
	vl := listen(t)
	port := vl.Addr().(*net.TCPAddr).Port
	vl.Close() // xray binds it itself

	pub, _ := id.Public()
	const sni, sid = "reality.test", "0123456789abcdef"
	node := model.Node{Name: "vps1", Address: "127.0.0.1", NodeKey: pub.NodeKey, Status: model.NodeActive,
		VLESS: &model.VLESS{Port: port, SNI: sni, Dest: tl.Addr().String(), PublicKey: pub.RealityPublicKey,
			ShortIDs: []string{sid}, Fingerprint: "chrome"}}
	peerUUID, devUUID := model.NewUUID(), model.NewUUID()
	for _, r := range []struct {
		kind, id string
		p        any
	}{
		{model.KindCluster, rep.ClusterID(), model.Cluster{Name: "it"}},
		{model.KindPeering, rep.ClusterID(), model.Peering{VLESSUUID: peerUUID}},
		{model.KindNode, pub.NodeID, node},
	} {
		if _, err := admin.Sign(rep, priv, r.kind, r.id, r.p, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	if resp := ag.Apply(rep.Records()); len(resp.Rejected) > 0 {
		t.Fatal(resp.Rejected)
	}
	if err := h.PutServer(admin.Server{Name: "vps1", Host: "192.0.2.1", SSHPort: 22, NodeID: pub.NodeID}); err != nil {
		t.Fatal(err)
	}

	// The node's xray, as the agent renders it (without the API and stats
	// services, which this in-process build does not link).
	cfg, err := xray.Render(xray.ServerConfig{APIAddr: "127.0.0.1:1",
		ClientAPIAddr: loopback.Listener.Addr().String(), AdminVLESSAddr: adminSrv.Listener.Addr().String(),
		Inbound: &xray.Inbound{Port: port, SNI: sni, Dest: tl.Addr().String(), PrivateKey: id.RealityKey, ShortIDs: []string{sid},
			Users: []xray.User{{Email: model.PeerUserID, UUID: peerUUID}, {Email: "d-phone", UUID: devUUID}}}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(cfg, &m)
	delete(m, "api")
	delete(m, "stats")
	m["log"] = map[string]any{"loglevel": "none", "access": "none"}
	cfg, _ = json.Marshal(m)
	xc, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("node config: %v", err)
	}
	inst, err := core.New(xc)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })

	a.Tunnel = Open
	a.SSHConnect = func(context.Context, admin.Server) (*adminops.Session, error) {
		return nil, errors.New("no SSH in this test")
	}

	res, err := a.ClientAdd(ctx, "alice", adminops.Limits{})
	if err != nil {
		t.Fatalf("client add: %v\n%s", err, lg.text())
	}
	if text := lg.text(); !strings.Contains(text, "connected: vps1 inside VLESS") || !strings.Contains(text, "delivered to 1 of 1 servers") {
		t.Fatalf("log:\n%s", text)
	}
	if v, _ := model.NewView(ag.Replica()); v.Clients[res.ID] == nil {
		t.Fatal("the agent does not have the client")
	}
	sts, err := a.ServerStatus(ctx, "")
	if err != nil || len(sts) != 1 || sts[0].Path != adminops.PathVLESS || sts[0].Health == nil || sts[0].Health.NodeID != pub.NodeID ||
		!sts[0].Health.Info.Has(agentapi.FeatureAdminVLESS) {
		t.Fatalf("server status: %+v %v", sts, err)
	}
	if _, err := a.Usage(ctx, ""); err != nil {
		t.Fatal(err)
	}

	// A device's credential: the tunnel works (the client API answers),
	// the admin listener is not reached, by its name or by its address.
	ep := adminops.VLESSEndpoint{NodeID: pub.NodeID, Address: "127.0.0.1", Port: port, SNI: sni, PublicKey: pub.RealityPublicKey,
		ShortID: sid, Fingerprint: "chrome", UUID: devUUID}
	dial, stop, err := Open(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	call := func(target, host string) (int, error) {
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, target) }}}
		req, _ := http.NewRequest(http.MethodGet, "http://"+host+"/v1/info", nil)
		agentapi.AdminSigner(priv, rep.ClusterID(), rep.ClusterID(), pub.NodeID, time.Now)(req, nil)
		resp, err := hc.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := call(agentapi.AdminServiceAddr, agentapi.AdminServiceHost); err == nil {
		t.Fatalf("device credential reached the admin listener: %d", code)
	}
	if code, err := call(adminSrv.Listener.Addr().String(), agentapi.AdminServiceHost); err == nil {
		t.Fatalf("device credential reached the admin listener by its address: %d", code)
	}
	// The same tunnel with the peer credential does reach it.
	ep.UUID = peerUUID
	dial, stop2, err := Open(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	if code, err := call(agentapi.AdminServiceAddr, agentapi.AdminServiceHost); err != nil || code != http.StatusOK {
		t.Fatalf("peer credential, signed request: %d %v", code, err)
	}
}
