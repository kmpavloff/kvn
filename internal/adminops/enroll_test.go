package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
)

// "device invite" while the admin reaches only one server (docs/M3.md,
// 3.6): the unreachable server counts as known if the reachable one
// replicates enrollments, exchanged with it at most 5 minutes ago and the
// unreachable one's latest report shows it replicates them too; an
// enrollment accepted by the unreachable server is then seen through the
// reachable one. --reset reads the unreachable agent's features from its
// report.
func TestDeviceInviteOneServerReachable(t *testing.T) {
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
	handlers := map[string]http.Handler{}
	for _, name := range []string{"vps1", "vps2"} {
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
			XrayConfigPath: filepath.Join(dir, "xray.json"), XrayConfigGID: -1,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { ag.Run(rctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		pub, _ := id.Public()
		if _, err := admin.Sign(rep, priv, model.KindNode, id.NodeID(), model.Node{Name: name, Address: "198.51.100.1",
			NodeKey: pub.NodeKey, Status: model.NodeActive, VLESS: &model.VLESS{Port: 443, SNI: "www.example.com",
				Dest: "www.example.com:443", PublicKey: pub.RealityPublicKey, ShortIDs: []string{"0123456789abcdef"}}}, false); err != nil {
			t.Fatal(err)
		}
		agents[name], handlers[name] = ag, ag.Handler()
		if err := h.PutServer(admin.Server{Name: name, Host: "198.51.100.1", SSHPort: 22, NodeID: id.NodeID()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	// vps1's view of its exchange with vps2, set by the test.
	var mu sync.Mutex
	var lastSync time.Time
	down := map[string]bool{}
	v2 := agents["vps2"].Identity()
	wrap := http.NewServeMux()
	wrap.Handle("/", handlers["vps1"])
	wrap.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		rr := httptest.NewRecorder()
		handlers["vps1"].ServeHTTP(rr, r)
		var hv agentapi.Health
		json.Unmarshal(rr.Body.Bytes(), &hv)
		mu.Lock()
		if !lastSync.IsZero() {
			hv.Peers = []agentapi.PeerStatus{{NodeID: v2.NodeID(), Name: "vps2", LastSync: lastSync, InSync: true}}
		}
		mu.Unlock()
		json.NewEncoder(w).Encode(hv)
	})
	addrs := map[string]string{}
	for name, hd := range map[string]http.Handler{"vps1": wrap, "vps2": handlers["vps2"]} {
		srv := httptest.NewServer(hd)
		t.Cleanup(srv.Close)
		addrs[name] = srv.Listener.Addr().String()
	}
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
	setDown := func(name string, v bool) { mu.Lock(); down[name] = v; mu.Unlock() }
	setSync := func(t time.Time) { mu.Lock(); lastSync = t; mu.Unlock() }
	// vps2's report as vps1 holds it, with the given features.
	report := func(features ...string) {
		t.Helper()
		now := time.Now().UTC()
		b, _ := json.Marshal(agentapi.ReportPayload{Time: now, Features: features})
		r := state.NodeReport{NodeID: v2.NodeID(), Seq: now.UnixNano(), Payload: b}
		r.Sign(v2.NodeKey)
		if n, rej := agents["vps1"].AcceptReports([]state.NodeReport{r}); n != 1 || len(rej) != 0 {
			t.Fatalf("report: %d %+v", n, rej)
		}
	}
	rlog := &logReporter{}
	rctx := WithReporter(ctx, rlog)

	if _, err := a.ClientAdd(rctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	res, err := a.DeviceAdd(rctx, DeviceAddRequest{Client: "alice", Name: "phone", Invite: true})
	if err != nil {
		t.Fatal(err)
	}
	did := res.DeviceID
	rlog.text()

	setDown("vps2", true)
	inviteOnce := func(reset bool) error {
		_, err := a.DeviceInvite(rctx, DeviceInviteRequest{Device: did, Reset: reset})
		return err
	}
	// No word of vps2 at all.
	if err := inviteOnce(false); CodeOf(err) != CodeServerUnreachable || !strings.Contains(err.Error(), "vps2 is not reachable") {
		t.Fatalf("vps2 unknown: %v", err)
	}
	// vps1 exchanged with vps2 a minute ago, but vps2's report is of an
	// agent that does not replicate enrollments.
	setSync(time.Now().Add(-time.Minute))
	report(agentapi.FeatureReenroll, agentapi.FeaturePeers)
	if err := inviteOnce(false); CodeOf(err) != CodeServerUnreachable || !strings.Contains(err.Error(), "does not replicate") {
		t.Fatalf("old agent on vps2: %v", err)
	}
	// Both replicate: the invite works.
	report(agentapi.FeatureReenroll, agentapi.FeaturePeers, agentapi.FeatureEnrollObs)
	if err := inviteOnce(false); err != nil {
		t.Fatalf("invite with vps2 known through vps1: %v", err)
	}
	if logs := rlog.text(); !strings.Contains(logs, "vps2: not reachable; its enrollments are known from vps1 (exchanged 1m0s ago)") {
		t.Fatalf("logs:\n%s", logs)
	}
	// The exchange is too old.
	setSync(time.Now().Add(-6 * time.Minute))
	if err := inviteOnce(false); CodeOf(err) != CodeServerUnreachable {
		t.Fatalf("exchange 6 minutes ago: %v", err)
	}
	setSync(time.Now().Add(-10 * time.Second))

	// The app enrolls through vps2 (with the newest invite); vps1 gets the
	// observation from it: the admin sees the enrollment through vps1.
	setDown("vps2", false)
	inv, err := a.DeviceInvite(rctx, DeviceInviteRequest{Device: did})
	if err != nil {
		t.Fatal(err)
	}
	setDown("vps2", true)
	tok := tokenOf(t, inv.Link)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	req := clientapi.NewRequest(clientapi.MethodEnroll, rep.ClusterID(), "", did, time.Now())
	req.DeviceKey, req.Token = key.Public().(ed25519.PublicKey), tok
	req.Sign(key)
	body, _ := json.Marshal(req)
	rr := httptest.NewRecorder()
	agents["vps2"].EnrollHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "http://"+clientapi.ServiceAddr+clientapi.PathEnroll, bytes.NewReader(body)))
	if rr.Code != 200 {
		t.Fatalf("enroll through vps2: %d %s", rr.Code, rr.Body.String())
	}
	if n, rej := agents["vps1"].AcceptObs(agents["vps2"].Obs(did)); n != 1 || len(rej) != 0 {
		t.Fatalf("observation to vps1: %d %+v", n, rej)
	}
	agents["vps1"].Tick(ctx)
	if err := inviteOnce(false); CodeOf(err) != CodeDeviceEnrolled {
		t.Fatalf("invite of a device enrolled through the unreachable server: %v", err)
	}
	list, err := a.DeviceList(rctx, "")
	if err != nil || len(list) != 1 || list[0].EnrolledAt == nil || list[0].EnrollConflict {
		t.Fatalf("device list through vps1: %+v %v", list, err)
	}
	// --reset: vps2's report must show it can re-enroll.
	report(agentapi.FeaturePeers, agentapi.FeatureEnrollObs)
	if err := inviteOnce(true); CodeOf(err) != CodeAgentTooOld || !strings.Contains(err.Error(), "vps2") {
		t.Fatalf("reset with vps2 unable to re-enroll: %v", err)
	}
	report(agentapi.FeatureReenroll, agentapi.FeaturePeers, agentapi.FeatureEnrollObs)
	if err := inviteOnce(true); err != nil {
		t.Fatalf("reset with vps2 known through vps1: %v", err)
	}
}

func tokenOf(t *testing.T, link string) []byte {
	t.Helper()
	inv, err := invite.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return inv.Token
}
