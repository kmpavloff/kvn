package kvncore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/provision"
	"kvn/internal/secret"
)

// A second admin app through the call interface (docs/ADMINS.md, 7): the
// main app invites, the new app joins (admin.join, then the operation
// admin.join_wait with its progress events), the main app checks the
// request and grants it; the new app manages the network inside VLESS,
// sees the names, hears admin_key_refused once revoked and leaves.
func TestCoreSecondAdmin(t *testing.T) {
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
	// From here the main app goes inside VLESS, as in the product (SSH is
	// the fallback).
	cl := fakenode.NewCluster(byHost["vps1.invalid"], byHost["vps2.invalid"])
	a.admin().Connect = nil
	a.admin().SSHConnect = func(ctx context.Context, srv admin.Server) (*adminops.Session, error) {
		return byHost[srv.Host].Connect(ctx, srv)
	}
	a.admin().Tunnel = cl.AdminTunnel
	a.must("client.add", map[string]any{"name": "alice"}, nil)

	var pair struct {
		PairingID string    `json:"pairing_id"`
		Link      string    `json:"link"`
		ExpiresAt time.Time `json:"expires_at"`
		SSH       bool      `json:"ssh"`
		Nodes     []string  `json:"nodes"`
	}
	a.must("admin.pair", map[string]any{"name": "phone", "ttl_sec": 600}, &pair)
	if len(pair.Nodes) != 2 || !strings.HasPrefix(pair.Link, "kvn://a/") || time.Until(pair.ExpiresAt) > 11*time.Minute {
		t.Fatalf("admin.pair: %+v", pair)
	}
	a.fails("admin.pair", map[string]any{"ttl_sec": 100000}, "bad_request")
	var pairings struct {
		Pairings []struct {
			PairingID string `json:"pairing_id"`
		} `json:"pairings"`
	}
	a.must("admin.pairings", nil, &pairings)
	if len(pairings.Pairings) != 1 || pairings.Pairings[0].PairingID != pair.PairingID {
		t.Fatalf("admin.pairings: %+v", pairings)
	}

	dirB, keyB := filepath.Join(t.TempDir(), "b"), newKey()
	b := openCore(t, dirB, keyB, nil, "")
	b.admin().Tunnel = cl.AdminTunnel
	b.admin().JoinPollInterval = 20 * time.Millisecond
	var li struct {
		ClusterID   string `json:"cluster_id"`
		ClusterName string `json:"cluster_name"`
		Name        string `json:"name"`
		Expired     bool   `json:"expired"`
		Nodes       []struct {
			Address string `json:"address"`
		} `json:"nodes"`
	}
	b.must("admin.inspect_link", map[string]any{"link": pair.Link}, &li)
	if li.ClusterName != "fam" || li.Name != "phone" || li.Expired || len(li.Nodes) != 2 {
		t.Fatalf("admin.inspect_link: %+v", li)
	}
	b.fails("admin.inspect_link", map[string]any{"link": "kvn://i/AQ"}, "pairing_invalid")
	b.fails("admin.join_wait", nil, "not_found")
	var ji struct {
		Request     string `json:"request"`
		KeyID       string `json:"key_id"`
		Fingerprint string `json:"fingerprint"`
		Name        string `json:"name"`
		Platform    string `json:"platform"`
	}
	b.must("admin.join", map[string]any{"link": pair.Link, "name": "Pixel"}, &ji)
	if ji.Name != "Pixel" || ji.Platform != "macos" || len(ji.Fingerprint) != 19 || !strings.HasPrefix(ji.Request, "kvn://r/") {
		t.Fatalf("admin.join: %+v", ji)
	}
	var st struct {
		Initialized bool `json:"initialized"`
		Join        *struct {
			Request     string `json:"request"`
			ClusterName string `json:"cluster_name"`
		} `json:"join"`
	}
	b.must("cluster.state", nil, &st)
	if st.Initialized || st.Join == nil || st.Join.Request != ji.Request || st.Join.ClusterName != "fam" {
		t.Fatalf("cluster.state while joining: %+v", st)
	}
	// The join is a list entry of its own, the active one.
	var nl networkList
	b.must("cluster.list", nil, &nl)
	if len(nl.Networks) != 1 || nl.Networks[0].State != "joining" || !nl.Networks[0].Active || nl.Networks[0].Name != "fam" ||
		nl.Networks[0].Join == nil {
		t.Fatalf("cluster.list while joining: %+v", nl)
	}

	// The wait, as an operation, with its progress.
	b.must("admin.join_wait", map[string]any{"operation_id": "join-1"}, nil)
	b.fails("admin.join_wait", map[string]any{"operation_id": "join-2"}, "busy")
	b.rec.wait(10*time.Second, func(e event) bool {
		var d struct {
			ID   string            `json:"operation_id"`
			Join map[string]string `json:"join"`
		}
		json.Unmarshal(e.Data, &d)
		return e.Type == "operation.progress" && d.ID == "join-1" && d.Join["state"] == "waiting"
	})
	var ri struct {
		Valid       bool   `json:"valid"`
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
		Platform    string `json:"platform"`
	}
	a.must("admin.inspect_request", map[string]any{"request": ji.Request}, &ri)
	if !ri.Valid || ri.Name != "Pixel" || ri.Fingerprint != ji.Fingerprint || ri.Platform != "macos" {
		t.Fatalf("admin.inspect_request: %+v", ri)
	}
	var g struct {
		Key  string `json:"key"`
		Name string `json:"name"`
		SSH  bool   `json:"ssh"`
	}
	a.must("admin.grant", map[string]any{"request": ji.Request}, &g)
	if g.Key != ji.KeyID || g.Name != "Pixel" || g.SSH {
		t.Fatalf("admin.grant: %+v", g)
	}
	end := b.rec.wait(10*time.Second, func(e event) bool {
		return opEvent("operation.done", "join-1")(e) || opEvent("operation.failed", "join-1")(e)
	})
	var done struct {
		Result struct {
			Initialized bool   `json:"initialized"`
			Root        bool   `json:"root"`
			AdminKey    string `json:"admin_key"`
			Servers     int    `json:"servers"`
			SSH         bool   `json:"ssh"`
			Clients     int    `json:"clients"`
		} `json:"result"`
	}
	json.Unmarshal(end.Data, &done)
	if end.Type != "operation.done" || !done.Result.Initialized || done.Result.Root || done.Result.AdminKey != ji.KeyID ||
		done.Result.Servers != 2 || done.Result.SSH || done.Result.Clients != 1 {
		t.Fatalf("admin.join_wait: %s", end.Raw)
	}
	for _, e := range b.rec.all() {
		if strings.Contains(e.Raw, pair.Link) || strings.Contains(e.Raw, ji.Request) {
			t.Fatalf("a link in an event: %s", e.Raw)
		}
	}

	// The new app at work, inside VLESS.
	env, _ := b.call("client.add", map[string]any{"name": "bob"})
	if env.Error != nil || !strings.Contains(strings.Join(env.Log, "\n"), "connected: vps1 inside VLESS, vps2 inside VLESS") {
		t.Fatalf("client.add on the new app: %+v", env)
	}
	var admins struct {
		Admins []struct {
			ID       string `json:"id"`
			Root     bool   `json:"root"`
			Self     bool   `json:"self"`
			Name     string `json:"name"`
			Platform string `json:"platform"`
			SSH      bool   `json:"ssh"`
		} `json:"admins"`
	}
	a.must("admin.rename", map[string]any{"key": g.Key, "name": "Pixel 9"}, nil)
	b.must("admin.list", nil, &admins)
	if len(admins.Admins) != 2 || !admins.Admins[0].Root || !admins.Admins[0].SSH || admins.Admins[1].Name != "Pixel 9" ||
		!admins.Admins[1].Self || admins.Admins[1].SSH || admins.Admins[1].Platform != "macos" {
		t.Fatalf("admin.list: %+v", admins)
	}
	a.fails("admin.grant", map[string]any{"request": ji.Request}, "pairing_used")
	// A helper: nothing over SSH; and only a co-owner takes over.
	b.fails("server.upgrade", map[string]any{"all": true}, "no_ssh_key")
	b.fails("server.add", map[string]any{"host": "vps3.invalid", "password": "x"}, "no_ssh_key")
	b.fails("cluster.takeover", nil, "no_ssh_key")
	a.fails("cluster.takeover", nil, "not_admin")
	// The overwrite note: the main app's change, then the helper's, of
	// the same person.
	a.must("client.set", map[string]any{"client": "alice", "max_devices": 3}, nil)
	b.must("client.pause", map[string]any{"client": "alice"}, nil)
	env, _ = a.call("client.list", nil)
	if env.Error != nil || !strings.Contains(strings.Join(env.Log, "\n"), `client alice was changed by admin "Pixel 9" after your change`) {
		t.Fatalf("client.list after an overwrite: %+v", env)
	}
	ow := a.rec.wait(5*time.Second, func(e event) bool { return e.Type == "record.overwritten" })
	if !strings.Contains(ow.Raw, `"kind":"client"`) || !strings.Contains(ow.Raw, `"name":"alice"`) || !strings.Contains(ow.Raw, `"by_name":"Pixel 9"`) {
		t.Fatalf("record.overwritten: %s", ow.Raw)
	}
	// Any admin renames the network (the cluster settings record), the
	// helper too; the main app sees it after its next sync.
	var renamed clusterInfo
	b.must("cluster.rename", map[string]any{"name": "Семья"}, &renamed)
	if renamed.Name != "Семья" {
		t.Fatalf("cluster.rename: %+v", renamed)
	}
	a.must("client.list", nil, nil)
	if a.must("cluster.state", nil, &renamed); renamed.Name != "Семья" {
		t.Fatalf("the main app after a sync: %+v", renamed)
	}
	if cfg, _ := b.admin().Home.Config(); cfg.ClusterName != "Семья" {
		t.Fatalf("the helper's config: %+v", cfg)
	}
	for _, bad := range []string{"", " fam", "fam ", "a\x00b", "a\u200bb", strings.Repeat("я", 17)} {
		b.fails("cluster.rename", map[string]any{"name": bad}, "bad_request")
	}
	b.fails("admin.pair", nil, "not_root")
	b.fails("admin.join", map[string]any{"link": pair.Link}, "already_initialized")

	// The main app's invites are sealed with the rest of its data.
	raw, err := os.ReadFile(filepath.Join(a.admin().Home.Dir, "pairings.json"))
	if err != nil || !secret.IsSealed(raw) {
		t.Fatalf("pairings.json not sealed: %v", err)
	}

	// The revocation plan: bob (added by the helper) is a person the
	// owner may keep with discard; keep needs discard.
	var plan struct {
		Key   string `json:"key"`
		SSH   bool   `json:"ssh"`
		Items []struct {
			Ref    string `json:"ref"`
			Group  string `json:"group"`
			Name   string `json:"name"`
			Keep   bool   `json:"keep"`
			Choice bool   `json:"choice"`
		} `json:"items"`
	}
	a.must("admin.revoke_plan", map[string]any{"key": g.Key, "discard": true}, &plan)
	bob := ""
	for _, it := range plan.Items {
		if it.Group == "people" && it.Name == "bob" && !it.Keep && it.Choice {
			bob = it.Ref
		}
	}
	if plan.Key != g.Key || plan.SSH || bob == "" {
		t.Fatalf("admin.revoke_plan: %+v", plan)
	}
	a.fails("admin.revoke", map[string]any{"key": g.Key, "keep": []string{bob}}, "bad_request")
	b.fails("admin.revoke_plan", map[string]any{"key": g.Key}, "not_root")

	// Revoked: the new app hears admin_key_refused, then leaves.
	var rv struct {
		Kept       []string `json:"kept"`
		Dropped    []string `json:"dropped"`
		SSH        bool     `json:"ssh"`
		SSHPending []string `json:"ssh_pending"`
	}
	a.must("admin.revoke", map[string]any{"key": g.Key, "discard": true, "keep": []string{bob}}, &rv)
	// The cluster settings record the helper signed (its rename) is a
	// service record: always kept, re-signed by the root.
	if len(rv.Kept) != 2 || !slices.Contains(rv.Kept, bob) || !slices.ContainsFunc(rv.Kept, func(r string) bool { return strings.HasPrefix(r, "cluster/") }) ||
		len(rv.Dropped) == 0 || rv.SSH || rv.SSHPending == nil {
		t.Fatalf("admin.revoke: %+v", rv)
	}
	b.fails("client.list", nil, "admin_key_refused")
	a.fails("admin.leave", nil, "bad_request")
	var left struct {
		Aside string `json:"aside"`
	}
	b.must("admin.leave", nil, &left)
	b.must("cluster.state", nil, &st)
	if st.Initialized || !strings.HasPrefix(left.Aside, "admins/n-") || !strings.Contains(left.Aside, ".previous-") {
		t.Fatalf("after admin.leave: %+v %+v", st, left)
	}
	if _, err := os.Stat(filepath.Join(dirB, left.Aside, "admin.key")); err != nil {
		t.Fatalf("the home was not set aside: %v", err)
	}
	b.fails("admin.leave", nil, "not_initialized")

	// A pending join is cancelled; its key is gone.
	a.must("admin.pair", nil, &pair)
	b.must("admin.join", map[string]any{"link": pair.Link, "name": "Pixel"}, nil)
	b.must("admin.join_cancel", nil, nil)
	b.fails("admin.join_cancel", nil, "not_found")
	if _, err := os.Stat(filepath.Join(b.admin().Home.Dir, "join.key")); !os.IsNotExist(err) {
		t.Fatalf("join.key left: %v", err)
	}
	var pc struct {
		Cancelled bool `json:"cancelled"`
	}
	a.must("admin.pair_cancel", map[string]any{"pairing_id": pair.PairingID}, &pc)
	a.fails("admin.pair_cancel", map[string]any{"pairing_id": pair.PairingID}, "not_found")
}
