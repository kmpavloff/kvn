package adminops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
)

// A server the admin cannot reach is shown from its latest report held by
// a reachable neighbour, verified with the node key of the admin's own
// records: a report a neighbour forged is not used.
func TestServerStatusViaReport(t *testing.T) {
	h := &admin.Home{Dir: t.TempDir()}
	a := New(h)
	ctx := context.Background()
	if _, err := a.CreateCluster(ctx, "it"); err != nil {
		t.Fatal(err)
	}
	root, _ := h.RootKey()
	priv, _ := h.AdminKey()
	rep, _ := h.Replica()
	agents := map[string]*agent.Agent{}
	addrs := map[string]string{}
	for _, name := range []string{"vps1", "vps2", "vps3"} {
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
			XrayConfigPath: filepath.Join(dir, "xray.json"), XrayConfigGID: -1, AgentVersion: "v-" + name,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		var handler http.Handler = ag.Handler()
		pub, _ := id.Public()
		if _, err := admin.Sign(rep, priv, model.KindNode, id.NodeID(), model.Node{Name: name, Address: "198.51.100.1",
			NodeKey: pub.NodeKey, Status: model.NodeActive}, false); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		agents[name], addrs[name] = ag, srv.Listener.Addr().String()
		if err := h.PutServer(admin.Server{Name: name, Host: "198.51.100.1", SSHPort: 22, NodeID: id.NodeID()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	for _, ag := range agents {
		if resp := ag.Apply(rep.Records()); len(resp.Rejected) > 0 {
			t.Fatalf("rejected: %+v", resp.Rejected)
		}
	}
	// vps2's report, as a neighbour round would bring it to vps1.
	made := time.Now().Add(-40 * time.Second).UTC().Truncate(time.Millisecond)
	p := agentapi.ReportPayload{Time: made, AgentVersion: "v-vps2", XrayVersion: "26.11.9",
		Health: agentapi.ReportHealth{XrayRunning: true, XrayUsers: 3, CPUPercent: 7}, Features: []string{agentapi.FeaturePeers},
		Peers: []agentapi.PeerStatus{{NodeID: agents["vps1"].Identity().NodeID(), Name: "vps1", InSync: true, LastSync: made}}}
	b, _ := json.Marshal(p)
	v2 := agents["vps2"].Identity()
	r := state.NodeReport{NodeID: v2.NodeID(), Seq: made.UnixMilli(), Payload: b}
	r.Sign(v2.NodeKey)
	if n, rej := agents["vps1"].AcceptReports([]state.NodeReport{r}); n != 1 || len(rej) != 0 {
		t.Fatalf("accept: %d %+v", n, rej)
	}
	// vps3 lies: a newer "report of vps2" signed with its own key, served
	// as is (an agent would not have kept it).
	forged := state.NodeReport{NodeID: v2.NodeID(), Seq: r.Seq + 1, Payload: []byte(`{"agent_version":"forged"}`)}
	forged.Sign(agents["vps3"].Identity().NodeKey)
	liar := http.NewServeMux()
	liar.Handle("/", agents["vps3"].Handler())
	liar.HandleFunc("GET /v1/reports", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(agentapi.ReportsResponse{Reports: []state.NodeReport{forged}})
	})
	lsrv := httptest.NewServer(liar)
	t.Cleanup(lsrv.Close)
	addrs["vps3"] = lsrv.Listener.Addr().String()

	var mu sync.Mutex
	down := map[string]bool{"vps2": true}
	a.Connect = func(ctx context.Context, srv admin.Server) (*Session, error) {
		mu.Lock()
		defer mu.Unlock()
		if down[srv.Name] {
			return nil, errors.New(srv.Name + ": connection refused")
		}
		addr := addrs[srv.Name]
		return &Session{Server: srv, API: agentapi.NewClient("", func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		})}, nil
	}
	check := func(name string) {
		t.Helper()
		list, err := a.ServerStatus(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		var st *ServerStatus
		for i := range list {
			if list[i].Name == "vps2" {
				st = &list[i]
			}
		}
		if st == nil || st.Problem != "unreachable" || st.Health == nil || st.Health.Via == nil {
			t.Fatalf("status of vps2: %+v", st)
		}
		hv := st.Health
		if hv.Via.Name != "vps1" || hv.Via.NodeID != agents["vps1"].Identity().NodeID() || !hv.Via.ReportTime.Equal(made) ||
			hv.Via.AgeSec < 39 || hv.Via.AgeSec > 60 {
			t.Fatalf("via: %+v", hv.Via)
		}
		if hv.AgentVersion != "v-vps2" || hv.XrayUsers != 3 || !hv.XrayRunning || hv.NodeID != v2.NodeID() ||
			len(hv.Peers) != 1 || !hv.Peers[0].InSync || hv.ClusterID != rep.ClusterID() {
			t.Fatalf("health from the report: %+v", hv)
		}
		for _, s := range list {
			if s.Name != "vps2" && (s.Health == nil || s.Health.Via != nil || s.Problem != "") {
				t.Fatalf("status of a reachable server: %+v", s)
			}
		}
	}
	check("")
	check("vps2") // asked for alone: the others are asked for its report
	// Nobody holds a report of it: no health, as before.
	mu.Lock()
	down["vps1"] = true
	mu.Unlock()
	list, err := a.ServerStatus(ctx, "vps2")
	if err != nil || len(list) != 1 || list[0].Health != nil {
		t.Fatalf("with the only holder down: %+v %v", list, err)
	}
}
