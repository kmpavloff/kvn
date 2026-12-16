package adminops

import (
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

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/store"
	"kvn/internal/xray"
)

type logReporter struct {
	mu   sync.Mutex
	logs []string
}

func (r *logReporter) Log(m string)                  { r.mu.Lock(); r.logs = append(r.logs, m); r.mu.Unlock() }
func (r *logReporter) Step(provision.Event)          {}
func (r *logReporter) Download(string, int64, int64) {}
func (r *logReporter) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := strings.Join(r.logs, "\n")
	r.logs = nil
	return s
}

type nopXray struct{}

func (nopXray) Users(context.Context) ([]xray.User, error)                 { return nil, nil }
func (nopXray) AddUsers(context.Context, int, []xray.User) error           { return nil }
func (nopXray) RemoveUsers(context.Context, []string) error                { return nil }
func (nopXray) UserStats(context.Context) (map[string]xray.Traffic, error) { return nil, nil }
func (nopXray) Uptime(context.Context) (int64, error)                      { return 1, nil }

// The first network command creates the peering record and delivers it;
// a server the command cannot reach is named with the hint that it gets
// the change from the others; with no server reached nothing is claimed.
func TestPeeringAndDeliveryTexts(t *testing.T) {
	h := &admin.Home{Dir: t.TempDir()}
	a := New(h)
	ctx := context.Background()
	if _, err := a.CreateCluster(ctx, "it"); err != nil {
		t.Fatal(err)
	}
	root, err := h.RootKey()
	if err != nil {
		t.Fatal(err)
	}
	agents := map[string]*agent.Agent{}
	apis := map[string]string{}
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
		srv := httptest.NewServer(ag.Handler())
		t.Cleanup(srv.Close)
		agents[name], apis[name] = ag, srv.Listener.Addr().String()
		if err := h.PutServer(admin.Server{Name: name, Host: "198.51.100.1", SSHPort: 22, NodeID: id.NodeID()}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	down := map[string]bool{}
	a.Connect = func(ctx context.Context, srv admin.Server) (*Session, error) {
		mu.Lock()
		defer mu.Unlock()
		if down[srv.Name] {
			return nil, errors.New(srv.Name + ": connection refused")
		}
		addr := apis[srv.Name]
		return &Session{Server: srv, API: agentapi.NewClient("", func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		})}, nil
	}
	setDown := func(name string, v bool) { mu.Lock(); down[name] = v; mu.Unlock() }
	rep := &logReporter{}
	rctx := WithReporter(ctx, rep)

	setDown("vps2", true)
	if _, err := a.ClientAdd(rctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	logs := rep.text()
	if !strings.Contains(logs, "delivered to 1 of 2 servers\n  vps2: not reached; it gets the change from the other servers") ||
		strings.Contains(logs, "vps1: not reached") {
		t.Fatalf("logs:\n%s", logs)
	}
	local, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	peering, ok := local.Get(model.KindPeering, local.ClusterID())
	if !ok {
		t.Fatal("no peering record after the first network command")
	}
	if got, ok := agents["vps1"].Replica().Get(model.KindPeering, local.ClusterID()); !ok || got.Version != peering.Version {
		t.Fatal("peering record not delivered")
	}
	if v, _ := model.NewView(local); v.Peering == nil {
		t.Fatal("peering record does not decode")
	}

	// The next command keeps it and delivers it to the server that was
	// down (its sync).
	setDown("vps2", false)
	if _, err := a.ClientAdd(rctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	if logs := rep.text(); !strings.Contains(logs, "delivered to 2 of 2 servers") || strings.Contains(logs, "not reached") {
		t.Fatalf("logs:\n%s", logs)
	}
	local, _ = h.Replica()
	if again, _ := local.Get(model.KindPeering, local.ClusterID()); again.Version != peering.Version {
		t.Fatal("peering record replaced")
	}
	if got, ok := agents["vps2"].Replica().Get(model.KindPeering, local.ClusterID()); !ok || got.Version != peering.Version {
		t.Fatal("peering record not synced to vps2")
	}

	// Nobody reached: not_delivered, no hint.
	setDown("vps1", true)
	setDown("vps2", true)
	_, err = a.ClientAdd(rctx, "carol", Limits{})
	if CodeOf(err) != CodeNotDelivered {
		t.Fatalf("err = %v", err)
	}
	if logs := rep.text(); strings.Contains(logs, "not reached") {
		t.Fatalf("logs:\n%s", logs)
	}
}
