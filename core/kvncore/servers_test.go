package kvncore

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/provision"
)

type serverInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Pinned   bool   `json:"pinned"`
	Reason   string `json:"reason"`
	FromID   string `json:"from_id"`
	FromName string `json:"from_name"`
}

type vpnState struct {
	State  string      `json:"state"`
	Link   string      `json:"link"`
	Server *serverInfo `json:"server"`
}

type serversResult struct {
	Servers []struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		State     string `json:"state"`
		LatencyMs int64  `json:"latency_ms"`
		Current   bool   `json:"current"`
	} `json:"servers"`
	Pinned string `json:"pinned"`
}

// twoNodeClient makes a cluster of two in-process nodes through an admin
// core and returns a client core enrolled with an invite of both, its
// directory and key, the nodes' server IDs (in profile order: by node ID)
// and names.
func twoNodeClient(t *testing.T) (b *testCore, dir string, key []byte, ids, names []string, nodes map[string]*fakenode.Node) {
	t.Helper()
	byHost := map[string]*fakenode.Node{"vps1.invalid": fakenode.New(t), "vps2.invalid": fakenode.New(t)}
	a := openCore(t, filepath.Join(t.TempDir(), "admin"), newKey(), nil, agentDir(t))
	a.admin().Provision = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
		return byHost[cfg.Target.Host].Provision(ctx, cfg)
	}
	a.admin().Connect = func(ctx context.Context, srv admin.Server) (*adminops.Session, error) {
		return byHost[srv.Host].Connect(ctx, srv)
	}
	a.must("cluster.create", map[string]any{"name": "fam"}, nil)
	for i, host := range []string{"vps1.invalid", "vps2.invalid"} {
		_, end := a.runOp("server.add", map[string]any{"host": host, "password": "x", "name": fmt.Sprintf("vps%d", i+1)}, 30*time.Second)
		if end.Type != "operation.done" {
			t.Fatalf("server.add %s: %s", host, end.Raw)
		}
	}
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		Invite struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

	cl := fakenode.NewCluster(byHost["vps1.invalid"], byHost["vps2.invalid"])
	dir, key = filepath.Join(t.TempDir(), "client"), newKey()
	b = openCore(t, dir, key, nil, "")
	b.accesses.SetTunnel(cl.Tunnel)
	b.must("profile.accept", map[string]any{"link": dev.Invite.Link}, nil)
	var r serversResult
	b.must("vpn.servers", nil, &r)
	if len(r.Servers) != 2 {
		t.Fatalf("vpn.servers: %+v", r)
	}
	nodes = map[string]*fakenode.Node{}
	for _, s := range r.Servers {
		ids, names = append(ids, s.ID), append(names, s.Name)
		for _, n := range byHost {
			if "vless:"+n.Agent().Identity().NodeID() == s.ID {
				nodes[s.ID] = n
			}
		}
	}
	// Clean events for the test.
	return b, dir, key, ids, names, nodes
}

func (c *testCore) serverEvents() []serverInfo {
	var out []serverInfo
	for _, e := range c.rec.all() {
		if e.Type == "vpn.server" {
			var s serverInfo
			json.Unmarshal(e.Data, &s)
			out = append(out, s)
		}
	}
	return out
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// Server choice through the full core: the list and its checks, the
// pinned server kept across a reopen, vpn.start with the stored choice
// and with prefer, vpn.select while running, vpn.server events, a refresh
// addressed to a given server, and failover: the real engine reaches
// neither fake node, so the link check through it fails; the nodes say
// (through the enrollment user) that access is active, so it is a dead
// link, and the other server answers a candidate check (through the
// client's tunnels) — the core moves to it.
func TestServerChoice(t *testing.T) {
	b, dir, key, ids, names, nodes := twoNodeClient(t)
	var r serversResult
	b.must("vpn.servers", map[string]any{"probe": false}, &r)
	if r.Pinned != "" || r.Servers[0].State != "unknown" || r.Servers[0].Current || !strings.HasPrefix(ids[0], "vless:") {
		t.Fatalf("vpn.servers while stopped: %+v", r)
	}
	b.must("vpn.servers", map[string]any{"probe": true}, &r)
	for _, s := range r.Servers {
		if s.State != "up" || s.LatencyMs < 1 {
			t.Fatalf("checked servers: %+v", r)
		}
	}
	b.fails("vpn.select", map[string]any{"server": "vless:nope"}, "bad_request")
	b.must("vpn.select", map[string]any{"server": ids[1]}, nil)

	// The choice is the device's, kept on disk.
	b.Close()
	b = openCore(t, dir, key, nil, "")
	b.accesses.SetTunnel(fakenode.NewCluster(nodes[ids[0]], nodes[ids[1]]).Tunnel)
	b.must("vpn.servers", nil, &r)
	if r.Pinned != ids[1] {
		t.Fatalf("pin after reopen: %+v", r)
	}

	// Started pinned: the stored choice.
	var st vpnState
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1}, &st)
	if st.Server == nil || st.Server.ID != ids[1] || !st.Server.Pinned || st.Server.Reason != "start" || st.Server.Name != names[1] {
		t.Fatalf("vpn.start pinned: %+v", st.Server)
	}
	// Pinned: the link check fails (the engine reaches no node), and the
	// core stays.
	deadline := time.Now().Add(40 * time.Second)
	for b.must("vpn.state", nil, &st); st.Link != "down"; b.must("vpn.state", nil, &st) {
		if time.Now().After(deadline) {
			t.Fatalf("link while pinned to an unreachable engine: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.Server.ID != ids[1] {
		t.Fatalf("moved off a pinned server: %+v", st.Server)
	}
	// Automatic: the link is down, so the core checks it now, finds it
	// dead, and moves to the server that answers.
	b.must("vpn.select", map[string]any{"server": ""}, &st)
	if st.Server.Pinned {
		t.Fatalf("select automatic: %+v", st.Server)
	}
	deadline = time.Now().Add(40 * time.Second)
	for b.must("vpn.state", nil, &st); st.Server.ID != ids[0]; b.must("vpn.state", nil, &st) {
		if time.Now().After(deadline) {
			t.Fatalf("no failover: %+v, events %+v", st.Server, b.serverEvents())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.Server.Reason != "failover" || st.Server.FromID != ids[1] || st.Server.FromName != names[1] || st.State != "running" {
		t.Fatalf("after failover: %+v", st)
	}
	evs := b.serverEvents()
	if len(evs) != 3 || evs[0].Reason != "start" || evs[1].Reason != "user" || evs[2].Reason != "failover" || evs[2].ID != ids[0] {
		t.Fatalf("vpn.server events: %+v", evs)
	}
	b.must("vpn.servers", nil, &r)
	if r.Pinned != "" || !r.Servers[0].Current {
		t.Fatalf("vpn.servers after failover: %+v", r)
	}
	b.must("vpn.stop", nil, nil)

	// prefer: the first candidate of an automatic start.
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1, "prefer": ids[1]}, &st)
	if st.Server.ID != ids[1] || st.Server.Pinned {
		t.Fatalf("vpn.start with prefer: %+v", st.Server)
	}
	b.must("vpn.stop", nil, nil)

	// A refresh addressed to a server (the one the Apple extension runs).
	before := nodes[ids[1]].Tunnels()["device"]
	b.must("profile.refresh", map[string]any{"server": ids[1]}, nil)
	if nodes[ids[1]].Tunnels()["device"] != before+1 {
		t.Fatalf("refresh did not ask %s first: %v", ids[1], nodes[ids[1]].Tunnels())
	}
}
