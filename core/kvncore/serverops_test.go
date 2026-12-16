package kvncore

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/admin"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/state"
)

// The admin's server operations through the core (docs/M3.md 7.2-7.5):
// server.set with the last-server guard, server.upgrade as an operation
// whose step events name the server, server.remove with its result.
func TestServerOps(t *testing.T) {
	node := fakenode.New(t)
	a := openCore(t, t.TempDir(), newKey(), node, agentDir(t))
	a.must("cluster.create", map[string]any{"name": "fam"}, nil)
	if _, end := a.runOp("server.add", map[string]any{"host": "vps.example", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	nodeID := node.Agent().Identity().NodeID()

	a.fails("server.set", map[string]any{"name": "vps1", "status": "paused"}, "bad_request")
	a.fails("server.set", map[string]any{"name": "vps1"}, "bad_request")
	a.fails("server.set", map[string]any{"name": "nope", "status": "active"}, "not_found")
	a.fails("server.set", map[string]any{"name": "vps1", "status": "excluded"}, "last_server")
	var set struct {
		Name, Status string
		NodeID       string `json:"node_id"`
		Managed      bool
	}
	a.must("server.set", map[string]any{"name": "vps1", "status": "draining", "force": true}, &set)
	if set.Status != model.NodeRetiring || set.NodeID != nodeID || !set.Managed {
		t.Fatalf("server.set: %+v", set)
	}
	a.must("server.set", map[string]any{"name": "vps1", "status": "active"}, &set)

	// server.upgrade: validation, then an operation with step events of
	// the server and the wait for the neighbours (none here).
	a.fails("server.upgrade", map[string]any{}, "bad_request")
	a.fails("server.upgrade", map[string]any{"all": true, "names": []string{"vps1"}}, "bad_request")
	a.admin.Upgrade = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
		if cfg.NodeID != nodeID {
			t.Errorf("upgrade of %s", cfg.NodeID)
		}
		cfg.Progress(provision.Event{Step: "agent", Title: "Install kvn-agent", Status: provision.Done, MessageID: "agent.done",
			MessageArgs: map[string]string{"sha256": "0123456789abcdef"}})
		return &provision.Result{}, nil
	}
	id, end := a.runOp("server.upgrade", map[string]any{"operation_id": "up-1", "all": true}, 30*time.Second)
	if id != "up-1" || end.Type != "operation.done" {
		t.Fatalf("server.upgrade: %s", end.Raw)
	}
	var up struct {
		Upgraded   []string `json:"upgraded"`
		NotStarted []string `json:"not_started"`
	}
	json.Unmarshal(decodeEnd(t, end).Result, &up)
	if len(up.Upgraded) != 1 || up.Upgraded[0] != "vps1" || up.NotStarted == nil {
		t.Fatalf("server.upgrade result: %s", end.Raw)
	}
	var steps []string
	for _, e := range opEvents(a.rec.all(), "up-1") {
		var p struct {
			Step *struct{ Step, Status, Server string } `json:"step"`
		}
		json.Unmarshal(e.Data, &p)
		if p.Step != nil {
			steps = append(steps, p.Step.Server+"/"+p.Step.Step+":"+p.Step.Status)
		}
	}
	if strings.Join(steps, ",") != "vps1/agent:done,vps1/peers:running,vps1/peers:skipped" {
		t.Fatalf("upgrade steps: %v", steps)
	}

	// server.status says whether the agent is outdated (the fake agent
	// announces no node_removal).
	var status struct {
		Servers []struct {
			Name     string `json:"name"`
			Outdated bool   `json:"outdated"`
		} `json:"servers"`
	}
	a.must("server.status", nil, &status)
	if len(status.Servers) != 1 {
		t.Fatalf("server.status: %+v", status)
	}

	// server.remove: the last active server needs force.
	a.fails("server.remove", map[string]any{"name": "vps1"}, "last_server")
	var rm struct {
		Name        string   `json:"name"`
		NodeID      string   `json:"node_id"`
		Compromised bool     `json:"compromised"`
		Uninstalled bool     `json:"uninstalled"`
		Warnings    []string `json:"warnings"`
	}
	a.must("server.remove", map[string]any{"name": "vps1", "force": true, "keep_files": true, "compromised": true}, &rm)
	if rm.Name != "vps1" || rm.NodeID != nodeID || !rm.Compromised || rm.Uninstalled || rm.Warnings == nil {
		t.Fatalf("server.remove: %+v", rm)
	}
	var list struct {
		Servers []any `json:"servers"`
	}
	a.must("server.list", nil, &list)
	if len(list.Servers) != 0 {
		t.Fatalf("server.list after remove: %+v", list)
	}
	// Recovery into a home with a cluster and no earlier recovery.
	a.fails("cluster.recover", map[string]any{"hosts": []map[string]any{{"host": "a"}, {"host": "b"}}}, "already_initialized")
}

// cluster.state tells whether the home came from a root recovery and
// names the nodes of the records it cannot log in to (docs/M3.md 7.8:
// the servers still to recover), from the local state only.
func TestClusterStateRecovery(t *testing.T) {
	node := fakenode.New(t)
	a := openCore(t, t.TempDir(), newKey(), node, agentDir(t))
	a.must("cluster.create", map[string]any{"name": "fam"}, nil)
	if _, end := a.runOp("server.add", map[string]any{"host": "vps.example", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	type recovery struct {
		OldClusterID string   `json:"old_cluster_id"`
		Unrecovered  []string `json:"unrecovered"`
	}
	var ci struct {
		Servers  int       `json:"servers"`
		Recovery *recovery `json:"recovery"`
	}
	a.must("cluster.state", nil, &ci)
	if ci.Servers != 1 || ci.Recovery != nil {
		t.Fatalf("cluster.state of a created cluster: %+v", ci)
	}

	// A recovered home: recovery.json, and a node of the old cluster that
	// the recovery carried over but this home does not log in to.
	home := a.admin.Home
	if err := home.SaveRecoveryState(map[string]any{"old_cluster_id": "0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	priv, err := home.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := home.Replica()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	lost := string(state.KeyIDOf(pub))
	if _, err := admin.Sign(rep, priv, model.KindNode, lost, model.Node{Name: "vps3", Address: "198.51.100.7", NodeKey: pub, Status: model.NodeActive}, false); err != nil {
		t.Fatal(err)
	}
	if err := home.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	ci.Recovery = nil
	a.must("cluster.state", nil, &ci)
	if ci.Recovery == nil || ci.Recovery.OldClusterID != "0123456789abcdef" || len(ci.Recovery.Unrecovered) != 1 || ci.Recovery.Unrecovered[0] != "vps3" {
		t.Fatalf("cluster.state of a recovered home: %+v", ci.Recovery)
	}
	// Removing the lost node finishes it: nothing left to recover.
	if _, err := admin.Sign(rep, priv, model.KindNode, lost, model.NodeTombstone{Name: "vps3", NodeKey: pub}, true); err != nil {
		t.Fatal(err)
	}
	if err := home.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	ci.Recovery = nil
	a.must("cluster.state", nil, &ci)
	if ci.Recovery == nil || ci.Recovery.Unrecovered == nil || len(ci.Recovery.Unrecovered) != 0 {
		t.Fatalf("cluster.state after removing the lost node: %+v", ci.Recovery)
	}
}
