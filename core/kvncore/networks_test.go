package kvncore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/provision"
	"kvn/internal/secret"
)

// listOf returns cluster.list.
func (c *testCore) listOf() networkList {
	c.t.Helper()
	var nl networkList
	c.must("cluster.list", nil, &nl)
	return nl
}

// tagsOf decodes the network tags of an event's data or an envelope.
func tagsOf(t *testing.T, raw []byte) (network, clusterID string) {
	t.Helper()
	var v struct {
		Network   string `json:"network"`
		ClusterID string `json:"cluster_id"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Network, v.ClusterID
}

// listChanged returns the cluster.list_changed events so far.
func listChanged(c *testCore) []struct {
	Active string   `json:"active"`
	IDs    []string `json:"ids"`
} {
	var out []struct {
		Active string   `json:"active"`
		IDs    []string `json:"ids"`
	}
	for _, e := range c.rec.all() {
		if e.Type != "cluster.list_changed" {
			continue
		}
		var d struct {
			Active string   `json:"active"`
			IDs    []string `json:"ids"`
		}
		json.Unmarshal(e.Data, &d)
		out = append(out, d)
	}
	return out
}

// One device manages two networks (issue #17, part 3): the second is
// created next to the first and becomes active; every admin method works
// on the active one; cluster.use switches; operations carry their
// network in every event and the list cannot change while one runs;
// leaving one keeps the other untouched; the list survives a reopen.
func TestManagedNetworks(t *testing.T) {
	byHost := map[string]*fakenode.Node{"vps1.invalid": fakenode.New(t), "vps2.invalid": fakenode.New(t)}
	var hold atomic.Pointer[chan struct{}]
	setup := func(a *adminops.Admin) {
		a.Provision = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
			if g := hold.Load(); g != nil {
				<-*g
			}
			return byHost[cfg.Target.Host].Provision(ctx, cfg)
		}
		a.Connect = func(ctx context.Context, srv admin.Server) (*adminops.Session, error) {
			return byHost[srv.Host].Connect(ctx, srv)
		}
	}
	dir, key, agents := t.TempDir(), newKey(), agentDir(t)
	c := openCore(t, dir, key, nil, agents)
	c.nets.setSetup(setup)

	if nl := c.listOf(); len(nl.Networks) != 0 || nl.Active != "" {
		t.Fatalf("cluster.list of a new app: %+v", nl)
	}
	c.fails("cluster.use", nil, "bad_request")
	c.fails("cluster.use", map[string]any{"id": "n-000000000000"}, "not_found")

	var fam clusterInfo
	c.must("cluster.create", map[string]any{"name": "fam"}, &fam)
	nl := c.listOf()
	if len(nl.Networks) != 1 || !nl.Networks[0].Active || nl.Networks[0].ClusterID != fam.ID || nl.Networks[0].Role != "main" ||
		!nl.Networks[0].SetupUnfinished || nl.Networks[0].State != "ready" || nl.Active != nl.Networks[0].ID {
		t.Fatalf("cluster.list after create: %+v", nl)
	}
	famID := nl.Networks[0].ID
	if _, end := c.runOp("server.add", map[string]any{"operation_id": "add-fam", "host": "vps1.invalid", "password": "x", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	for _, e := range opEvents(c.rec.all(), "add-fam") {
		if n, cid := tagsOf(t, e.Data); n != famID || cid != fam.ID {
			t.Fatalf("%s of server.add without its network: %s", e.Type, e.Raw)
		}
	}
	c.must("client.add", map[string]any{"name": "alice"}, nil)
	if nl := c.listOf(); nl.Networks[0].SetupUnfinished || nl.Networks[0].Servers != 1 || nl.Networks[0].Clients != 1 {
		t.Fatalf("cluster.list with a server: %+v", nl)
	}

	// A second network: next to the first, active at once.
	c.rec.clear()
	var dacha clusterInfo
	c.must("cluster.create", map[string]any{"name": "dacha"}, &dacha)
	nl = c.listOf()
	if dacha.ID == fam.ID || len(nl.Networks) != 2 || nl.Networks[0].ID != famID || nl.Networks[0].Active ||
		!nl.Networks[1].Active || nl.Networks[1].ClusterID != dacha.ID || !nl.Networks[1].SetupUnfinished {
		t.Fatalf("cluster.list with two networks: %+v", nl)
	}
	dachaID := nl.Networks[1].ID
	if ev := listChanged(c); len(ev) != 1 || ev[0].Active != dachaID || len(ev[0].IDs) != 2 {
		t.Fatalf("cluster.list_changed after create: %+v", ev)
	}
	var st clusterInfo
	if c.must("cluster.state", nil, &st); st.ID != dacha.ID {
		t.Fatalf("cluster.state is not the new network: %+v", st)
	}
	var clients struct {
		Clients []struct{ Name string } `json:"clients"`
	}
	if c.must("client.list", nil, &clients); len(clients.Clients) != 0 {
		t.Fatalf("client.list of the new network: %+v", clients)
	}
	if _, end := c.runOp("server.add", map[string]any{"host": "vps2.invalid", "password": "x", "name": "vps2"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add on the second network: %s", end.Raw)
	}
	env, raw := c.call("client.add", map[string]any{"name": "bob"})
	if n, cid := tagsOf(t, []byte(raw)); env.Error != nil || n != dachaID || cid != dacha.ID {
		t.Fatalf("client.add without its network: %s", raw)
	}

	// Back to the first: its people and servers.
	c.rec.clear()
	c.must("cluster.use", map[string]any{"id": famID}, &nl)
	if nl.Active != famID {
		t.Fatalf("cluster.use: %+v", nl)
	}
	if c.must("client.list", nil, &clients); len(clients.Clients) != 1 || clients.Clients[0].Name != "alice" {
		t.Fatalf("client.list of the first network: %+v", clients)
	}
	var servers struct {
		Servers []struct{ Name string } `json:"servers"`
	}
	if c.must("server.list", nil, &servers); len(servers.Servers) != 1 || servers.Servers[0].Name != "vps1" {
		t.Fatalf("server.list of the first network: %+v", servers)
	}
	c.must("cluster.use", map[string]any{"id": famID}, nil)
	if ev := listChanged(c); len(ev) != 1 || ev[0].Active != famID {
		t.Fatalf("cluster.list_changed after cluster.use (twice): %+v", ev)
	}

	// While an operation runs on a network, the list stays as it is; the
	// operation stays on its network.
	g := make(chan struct{})
	hold.Store(&g)
	c.must("server.add", map[string]any{"operation_id": "add-hold", "host": "vps1.invalid", "password": "x", "name": "vps1"}, nil)
	c.rec.wait(5*time.Second, opEvent("operation.started", "add-hold"))
	c.fails("cluster.use", map[string]any{"id": dachaID}, "busy")
	c.fails("cluster.create", map[string]any{"name": "x"}, "busy")
	c.fails("admin.leave", map[string]any{"force": true}, "busy")
	c.fails("cluster.takeover", nil, "busy")
	c.must("client.list", nil, nil) // other calls go on
	hold.Store(nil)
	close(g)
	end := c.rec.wait(30*time.Second, func(e event) bool {
		return opEvent("operation.done", "add-hold")(e) || opEvent("operation.failed", "add-hold")(e)
	})
	if n, _ := tagsOf(t, end.Data); end.Type != "operation.done" || n != famID {
		t.Fatalf("held server.add: %s", end.Raw)
	}

	// Leaving the second network sets its home aside; the first is
	// untouched.
	c.must("cluster.use", map[string]any{"id": dachaID}, nil)
	before := files(t, filepath.Join(dir, "admins", famID))
	c.fails("admin.leave", nil, "bad_request") // the root key: only with force
	var left struct {
		Aside string `json:"aside"`
	}
	c.must("admin.leave", map[string]any{"force": true}, &left)
	if !strings.HasPrefix(left.Aside, "admins/"+dachaID+".previous-") {
		t.Fatalf("admin.leave: %+v", left)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(left.Aside), "admin.key")); err != nil {
		t.Fatalf("the left network's home was not kept: %v", err)
	}
	nl = c.listOf()
	if len(nl.Networks) != 1 || nl.Active != famID || !nl.Networks[0].Active {
		t.Fatalf("cluster.list after leaving one: %+v", nl)
	}
	if c.must("cluster.state", nil, &st); st.ID != fam.ID {
		t.Fatalf("cluster.state after leaving the other: %+v", st)
	}
	sameBytes(t, "the first network", before, files(t, filepath.Join(dir, "admins", famID)))

	// The list survives a reopen.
	c.Close()
	c = openCore(t, dir, key, nil, agents)
	c.nets.setSetup(setup)
	if nl2 := c.listOf(); len(nl2.Networks) != 1 || nl2.Active != famID || nl2.Networks[0].ClusterID != fam.ID {
		t.Fatalf("cluster.list after a reopen: %+v", nl2)
	}

	// Without networks: a vacant slot is active (not listed), the admin
	// methods answer as in an app without a network, and the next
	// network goes into that slot.
	c.must("admin.leave", map[string]any{"force": true}, nil)
	if nl := c.listOf(); len(nl.Networks) != 0 || nl.Active != "" {
		t.Fatalf("cluster.list after leaving the last: %+v", nl)
	}
	_, raw = c.call("client.list", nil)
	if n, _ := tagsOf(t, []byte(raw)); !strings.Contains(raw, "not_initialized") || n == "" {
		t.Fatalf("client.list without a network: %s", raw)
	}
	c.must("cluster.create", map[string]any{"name": "again"}, nil)
	x, err := readNetworks(dir, sealedOf(t, key))
	if err != nil || len(x.Networks) != 1 {
		t.Fatalf("index after creating into the vacant slot: %+v %v", x, err)
	}
}

func sealedOf(t *testing.T, key []byte) *secret.Sealed {
	s, err := secret.NewSealed(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sameBytes fails unless the two file maps are equal.
func sameBytes(t *testing.T, what string, want, got map[string][]byte) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: files %v, want %v", what, keys(got), keys(want))
	}
	for k, v := range want {
		if !bytes.Equal(got[k], v) {
			t.Fatalf("%s: %s changed", what, k)
		}
	}
}

// Joining a network as an admin device adds it next to the network this
// device manages already; the wait goes on in the background for its own
// network (not counted by the busy rule) while another one is active;
// the same network cannot be added twice; leaving it keeps the other.
func TestManagedNetworkJoin(t *testing.T) {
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
		if _, end := a.runOp("server.add", map[string]any{"host": host, "password": "x", "name": fmt.Sprintf("vps%d", i+1)}, 30*time.Second); end.Type != "operation.done" {
			t.Fatalf("server.add %s: %s", host, end.Raw)
		}
	}
	cl := fakenode.NewCluster(byHost["vps1.invalid"], byHost["vps2.invalid"])
	a.admin().Connect = nil
	a.admin().SSHConnect = func(ctx context.Context, srv admin.Server) (*adminops.Session, error) {
		return byHost[srv.Host].Connect(ctx, srv)
	}
	a.admin().Tunnel = cl.AdminTunnel
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var famState clusterInfo
	a.must("cluster.state", nil, &famState)
	var pair struct {
		Link string `json:"link"`
	}
	a.must("admin.pair", map[string]any{"name": "phone"}, &pair)

	b := openCore(t, filepath.Join(t.TempDir(), "b"), newKey(), nil, "")
	b.nets.setSetup(func(x *adminops.Admin) {
		x.Tunnel = cl.AdminTunnel
		x.JoinPollInterval = 20 * time.Millisecond
	})
	var own clusterInfo
	b.must("cluster.create", map[string]any{"name": "own"}, &own)
	var ji struct {
		Request string `json:"request"`
	}
	_, raw := b.call("admin.join", map[string]any{"link": pair.Link, "name": "Pixel"})
	if n, cid := tagsOf(t, []byte(raw)); n == "" || cid != famState.ID {
		t.Fatalf("admin.join without its network: %s", raw)
	}
	b.must("admin.join", map[string]any{"link": pair.Link, "name": "Pixel"}, &ji) // the same request again
	nl := b.listOf()
	if len(nl.Networks) != 2 || nl.Networks[0].ClusterID != own.ID || nl.Networks[1].State != "joining" || !nl.Networks[1].Active ||
		nl.Networks[1].ClusterID != famState.ID || nl.Networks[1].Join == nil || nl.Networks[1].Join.Request != ji.Request {
		t.Fatalf("cluster.list while joining: %+v", nl)
	}
	ownID, famID := nl.Networks[0].ID, nl.Networks[1].ID

	// The wait for the joined network, then back to the own network while
	// it waits.
	b.must("admin.join_wait", map[string]any{"operation_id": "join-1", "id": famID}, nil)
	b.fails("admin.join_wait", map[string]any{"id": famID}, "busy")
	b.fails("admin.join_wait", map[string]any{"id": ownID}, "already_initialized")
	b.must("cluster.use", map[string]any{"id": ownID}, nil)
	a.must("admin.grant", map[string]any{"request": ji.Request}, nil)
	end := b.rec.wait(30*time.Second, func(e event) bool {
		return opEvent("operation.done", "join-1")(e) || opEvent("operation.failed", "join-1")(e)
	})
	if end.Type != "operation.done" {
		t.Fatalf("admin.join_wait: %s", end.Raw)
	}
	for _, e := range opEvents(b.rec.all(), "join-1") {
		if n, cid := tagsOf(t, e.Data); n != famID || cid != famState.ID {
			t.Fatalf("%s of admin.join_wait without its network: %s", e.Type, e.Raw)
		}
	}
	nl = b.listOf()
	if len(nl.Networks) != 2 || nl.Active != ownID || nl.Networks[1].State != "ready" || nl.Networks[1].Role != "helper" ||
		nl.Networks[1].ClusterID != famState.ID {
		t.Fatalf("cluster.list after the grant: %+v", nl)
	}
	var st clusterInfo
	if b.must("cluster.state", nil, &st); st.ID != own.ID {
		t.Fatalf("the active network changed under the wait: %+v", st)
	}
	b.fails("admin.join", map[string]any{"link": pair.Link}, "already_initialized")

	// The joined network works; leaving it keeps the own one.
	b.must("cluster.use", map[string]any{"id": famID}, nil)
	var clients struct {
		Clients []struct{ Name string } `json:"clients"`
	}
	if b.must("client.list", nil, &clients); len(clients.Clients) != 1 || clients.Clients[0].Name != "alice" {
		t.Fatalf("client.list of the joined network: %+v", clients)
	}
	b.must("admin.leave", nil, nil)
	if nl := b.listOf(); len(nl.Networks) != 1 || nl.Active != ownID {
		t.Fatalf("cluster.list after leaving the joined network: %+v", nl)
	}

	// A join can be dropped: the entry leaves the list, the other one is
	// active again.
	a.must("admin.pair", map[string]any{"name": "phone"}, &pair)
	b.must("admin.join", map[string]any{"link": pair.Link, "name": "Pixel"}, nil)
	if nl := b.listOf(); len(nl.Networks) != 2 || nl.Networks[1].State != "joining" || !nl.Networks[1].Active {
		t.Fatalf("cluster.list while joining again: %+v", nl)
	}
	b.must("admin.join_cancel", nil, nil)
	if nl := b.listOf(); len(nl.Networks) != 1 || nl.Active != ownID {
		t.Fatalf("cluster.list after the cancelled join: %+v", nl)
	}
}

// "Become the main device" swaps the home of one network inside its own
// slot: a takeover stopped between its renames (the old home set aside,
// the new one in <id>.takeover) is an entry of the list, is continued by
// cluster.takeover on that network, survives a damaged index, and leaves
// the other network's files as they were.
func TestManagedNetworkTakeover(t *testing.T) {
	dir, key, agents := t.TempDir(), newKey(), agentDir(t)
	c := openCore(t, dir, key, nil, agents)
	var fam, dacha clusterInfo
	c.must("cluster.create", map[string]any{"name": "fam"}, &fam)
	c.must("cluster.create", map[string]any{"name": "dacha"}, &dacha)
	nl := c.listOf()
	famID, dachaID := nl.Networks[0].ID, nl.Networks[1].ID
	c.must("cluster.use", map[string]any{"id": famID}, nil)
	before := files(t, filepath.Join(dir, "admins", famID))

	home := filepath.Join(dir, "admins", dachaID)
	if err := os.Rename(home, home+".takeover"); err != nil {
		t.Fatal(err)
	}
	nl = c.listOf()
	if len(nl.Networks) != 2 || nl.Networks[1].State != "takeover" || !nl.Networks[1].Takeover || nl.Networks[1].ClusterID != dacha.ID {
		t.Fatalf("cluster.list with a takeover to finish: %+v", nl)
	}

	// A damaged index is made anew from the directories, the takeover's
	// included.
	c.Close()
	if err := os.WriteFile(filepath.Join(dir, "admins", "networks.json"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	c = openCore(t, dir, key, nil, agents)
	nl = c.listOf()
	if len(nl.Networks) != 2 {
		t.Fatalf("cluster.list after a damaged index: %+v", nl)
	}

	c.must("cluster.use", map[string]any{"id": dachaID}, nil)
	_, end := c.runOp("cluster.takeover", nil, 30*time.Second)
	if n, _ := tagsOf(t, end.Data); end.Type != "operation.done" || n != dachaID {
		t.Fatalf("continued takeover: %s", end.Raw)
	}
	var st clusterInfo
	if c.must("cluster.state", nil, &st); !st.Initialized || st.ID != dacha.ID {
		t.Fatalf("cluster.state after the takeover: %+v", st)
	}
	if _, err := os.Stat(home + ".takeover"); !os.IsNotExist(err) {
		t.Fatalf("the takeover directory is still there: %v", err)
	}
	nl = c.listOf()
	if len(nl.Networks) != 2 || nl.Networks[1].State != "ready" || nl.Networks[1].Takeover {
		t.Fatalf("cluster.list after the takeover: %+v", nl)
	}
	sameBytes(t, "the other network", before, files(t, filepath.Join(dir, "admins", famID)))
}

// testdata/storage-v3 was written by the core of storage format 3 before
// managed networks (commit 321578a, TestMakeV3Fixture): an admin app
// with a network, a server, a person and a connection of its own, and a
// client app. This core opens it without changing a file, shows the same
// and lists the network; a second network added next to it leaves the
// first one's files (admin key, cluster SSH key, records) as they were.
func TestStorageV3Written(t *testing.T) {
	src := filepath.Join("testdata", "storage-v3")
	raw, err := os.ReadFile(filepath.Join(src, "keys.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ks := strings.Fields(string(raw))
	keyA, _ := hex.DecodeString(ks[0])
	keyB, _ := hex.DecodeString(ks[1])
	want, _ := os.ReadFile(filepath.Join(src, "snapshot.txt"))
	dirA, dirB := filepath.Join(t.TempDir(), "admin-app"), filepath.Join(t.TempDir(), "client-app")
	for _, d := range [][2]string{{"admin-app", dirA}, {"client-app", dirB}} {
		if err := os.CopyFS(d[1], os.DirFS(filepath.Join(src, d[0]))); err != nil {
			t.Fatal(err)
		}
	}
	origA, origB := files(t, dirA), files(t, dirB)
	a := openCore(t, dirA, keyA, nil, "")
	b := openCore(t, dirB, keyB, nil, "")
	sameBytes(t, "admin app after opening", origA, files(t, dirA))
	sameBytes(t, "client app after opening", origB, files(t, dirB))
	a.listOf()
	b.listOf()
	sameBytes(t, "admin app after cluster.list", origA, files(t, dirA))
	sameBytes(t, "client app after cluster.list", origB, files(t, dirB))
	if got := snapshot3(t, a, b); got != string(want) {
		t.Fatalf("format 3 data as this core shows it:\n%s\nas written:\n%s", got, want)
	}
	// Split tunnelling settings (docs/M5.md, 5) are optional files of the
	// same format: without them the defaults, and nothing is written.
	var rg routingResult
	b.must("routing.get", nil, &rg)
	if rg.Mode != "network" || rg.ModeEffective != "all" || len(rg.Device.Rules) != 0 || len(rg.Device.Lists) != 0 {
		t.Fatalf("routing of a format 3 access: %+v", rg)
	}
	if p := vpnConfig(t, b); p.Routing.Split() {
		t.Fatalf("engine routing of a format 3 access: %+v", p.Routing)
	}
	sameBytes(t, "client app after routing.get", origB, files(t, dirB))
	nla, nlb := a.listOf(), b.listOf()
	if len(nla.Networks) != 1 || nla.Networks[0].Role != "main" || nla.Networks[0].Servers != 1 || nla.Networks[0].Name != "fam-q7Zx" ||
		!nla.Networks[0].Active || len(nlb.Networks) != 0 {
		t.Fatalf("cluster.list: %+v / %+v", nla, nlb)
	}

	// A second network next to the first.
	famID := nla.Networks[0].ID
	famFiles := files(t, filepath.Join(dirA, "admins", famID))
	a.must("cluster.create", map[string]any{"name": "dacha"}, nil)
	a.must("cluster.use", map[string]any{"id": famID}, nil)
	sameBytes(t, "the first network", famFiles, files(t, filepath.Join(dirA, "admins", famID)))
	if got := snapshot3(t, a, b); got != string(want) {
		t.Fatalf("after a second network:\n%s\nas written:\n%s", got, want)
	}

	// The client app's vacant slot takes its first network.
	b.must("cluster.create", map[string]any{"name": "own"}, nil)
	x, err := readNetworks(dirB, sealedOf(t, keyB))
	if err != nil || len(x.Networks) != 1 {
		t.Fatalf("client app's index: %+v %v", x, err)
	}
}
