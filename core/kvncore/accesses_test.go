package kvncore

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
)

type accessList struct {
	Accesses []struct {
		ID     string        `json:"id"`
		Active bool          `json:"active"`
		State  *profileState `json:"state"`
		Error  *struct {
			Code string `json:"code"`
		} `json:"error"`
	} `json:"accesses"`
	Active string `json:"active"`
}

// network is an admin app with its own node, a server and a person.
type network struct {
	a    *testCore
	node *fakenode.Node
}

func newNetwork(t *testing.T, name, host string) *network {
	t.Helper()
	node := fakenode.New(t)
	a := openCore(t, filepath.Join(t.TempDir(), name), newKey(), node, agentDir(t))
	a.must("cluster.create", map[string]any{"name": name}, nil)
	if _, end := a.runOp("server.add", map[string]any{"host": host, "password": "x", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	return &network{a: a, node: node}
}

func (n *network) invite(name string) (id, link string) {
	var d struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	n.a.must("device.add", map[string]any{"client": "alice", "name": name, "invite": true}, &d)
	return d.DeviceID, d.Invite.Link
}

func profileChanged(e event) (id string, st *profileState, ok bool) {
	if e.Type != "profile.changed" {
		return "", nil, false
	}
	var d struct {
		ID    string        `json:"id"`
		State *profileState `json:"state"`
	}
	if json.Unmarshal(e.Data, &d) != nil {
		return "", nil, false
	}
	return d.ID, d.State, true
}

// Several accesses (issue #17): an invite adds an access next to the
// others and makes it active; the same network and device updates its
// access; the user switches and removes; refreshing an inactive access
// does not touch the active one (no profile.changed); switching and
// removing are refused while this core's VPN runs.
func TestProfileAccesses(t *testing.T) {
	kvn, usa := newNetwork(t, "kvn", "vps.kvn.example"), newNetwork(t, "USA", "vps.usa.example")
	phone, link1 := kvn.invite("phone")
	_, link2 := usa.invite("phone")

	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), nil, "")
	b.accesses.SetTunnel(fakenode.NewCluster(kvn.node, usa.node).Tunnel)
	var l accessList
	if b.must("profile.list", nil, &l); len(l.Accesses) != 0 || l.Active != "" {
		t.Fatalf("empty list: %+v", l)
	}
	b.fails("profile.state", nil, "not_enrolled")

	var ps profileState
	b.must("profile.accept", map[string]any{"link": link1}, &ps)
	if ps.ClusterName != "kvn" || ps.DeviceID != phone {
		t.Fatalf("first accept: %+v", ps)
	}
	b.must("profile.list", nil, &l)
	first := l.Active
	var insp struct {
		AccessID string `json:"access_id"`
	}
	b.must("profile.inspect", map[string]any{"link": link2}, &insp)
	if insp.AccessID != "" {
		t.Fatalf("a new network's invite would update %s", insp.AccessID)
	}
	b.must("profile.inspect", map[string]any{"link": link1}, &insp)
	if insp.AccessID != first {
		t.Fatalf("the same invite would update %q, want %s", insp.AccessID, first)
	}

	// The second network is added (replace is ignored), active.
	b.must("profile.accept", map[string]any{"link": link2, "replace": true}, &ps)
	if ps.ClusterName != "USA" {
		t.Fatalf("second accept: %+v", ps)
	}
	b.rec.wait(5*time.Second, func(e event) bool { _, st, ok := profileChanged(e); return ok && st != nil && st.ClusterName == "USA" })
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "profile.list_changed" })
	b.must("profile.list", nil, &l)
	if len(l.Accesses) != 2 || l.Accesses[0].ID != first || l.Accesses[0].Active || !l.Accesses[1].Active ||
		l.Accesses[0].State.ClusterName != "kvn" || l.Accesses[1].State.ClusterName != "USA" || l.Active != l.Accesses[1].ID {
		t.Fatalf("list: %+v", l)
	}
	second := l.Active
	// Each access its own device key.
	if a, b := l.Accesses[0].ID, l.Accesses[1].ID; a == b {
		t.Fatal("one ID for two accesses")
	}
	cl1, _ := b.accesses.Get(first)
	cl2, _ := b.accesses.Get(second)
	k1, _ := cl1.DeviceKeyID()
	k2, _ := cl2.DeviceKeyID()
	if k1 == "" || k1 == k2 {
		t.Fatalf("device keys %q %q", k1, k2)
	}

	// Each access keeps its own pinned server.
	var cfg struct {
		Profile struct {
			Name    string `json:"name"`
			Servers []struct {
				ID string `json:"id"`
			} `json:"servers"`
		} `json:"profile"`
	}
	b.must("vpn.config", nil, &cfg)
	if cfg.Profile.Name != "USA" {
		t.Fatalf("vpn.config of the active access: %+v", cfg.Profile)
	}
	b.must("vpn.select", map[string]any{"server": cfg.Profile.Servers[0].ID}, nil)
	var sr serversResult
	if b.must("vpn.servers", nil, &sr); sr.Pinned != cfg.Profile.Servers[0].ID {
		t.Fatalf("pinned: %+v", sr)
	}

	// Refreshing the inactive access: its state, no profile.changed.
	b.rec.clear()
	b.must("profile.refresh", map[string]any{"id": first}, &ps)
	if ps.ClusterName != "kvn" {
		t.Fatalf("refresh of the inactive access: %+v", ps)
	}
	b.must("profile.refresh", nil, &ps)
	if ps.ClusterName != "USA" {
		t.Fatalf("refresh of the active access: %+v", ps)
	}
	b.rec.wait(5*time.Second, func(e event) bool { _, st, ok := profileChanged(e); return ok && st != nil && st.ClusterName == "USA" })
	for _, e := range b.rec.all() {
		if _, st, ok := profileChanged(e); ok && (st == nil || st.ClusterName != "USA") {
			t.Fatalf("profile.changed for the inactive access: %s", e.Raw)
		}
	}
	b.fails("profile.refresh", map[string]any{"id": "a-000000000000"}, "not_found")

	// Switching: refused while the VPN runs, then the other network.
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1}, nil)
	b.fails("profile.use", map[string]any{"id": first}, "vpn_running")
	b.fails("profile.remove", map[string]any{"id": second}, "vpn_running")
	b.fails("profile.accept", map[string]any{"link": link1}, "vpn_running")
	// The inactive one can go while the VPN runs; it is not removed here.
	b.must("vpn.stop", nil, nil)
	b.rec.clear()
	b.must("profile.use", map[string]any{"id": first}, &l)
	if l.Active != first {
		t.Fatalf("after use: %+v", l)
	}
	b.rec.wait(5*time.Second, func(e event) bool {
		id, st, ok := profileChanged(e)
		return ok && id == first && st != nil && st.ClusterName == "kvn"
	})
	b.must("profile.state", nil, &ps)
	if ps.ClusterName != "kvn" {
		t.Fatalf("profile.state after use: %+v", ps)
	}
	if b.must("vpn.servers", nil, &sr); sr.Pinned != "" || len(sr.Servers) != 1 || sr.Servers[0].State != "unknown" {
		t.Fatalf("the other access's server choice leaked: %+v", sr)
	}
	b.fails("profile.use", map[string]any{"id": "a-000000000000"}, "not_found")
	b.fails("profile.use", nil, "bad_request")

	// Back: the pin of that access is still there.
	b.must("profile.use", map[string]any{"id": second}, nil)
	if b.must("vpn.servers", nil, &sr); sr.Pinned != cfg.Profile.Servers[0].ID {
		t.Fatalf("pin of the second access: %+v", sr)
	}

	// Removing the active one: the first remaining becomes active.
	b.rec.clear()
	b.must("profile.remove", map[string]any{"id": second}, &l)
	if len(l.Accesses) != 1 || l.Active != first {
		t.Fatalf("after remove: %+v", l)
	}
	b.rec.wait(5*time.Second, func(e event) bool { id, _, ok := profileChanged(e); return ok && id == first })
	if _, err := b.accesses.Get(second); err == nil {
		t.Fatal("removed access still there")
	}
	// The removed network's invite cannot come back (used), the list stays.
	b.fails("profile.accept", map[string]any{"link": link2}, "invite_used")
	// Removing the last: no access, profile.changed without a state.
	b.rec.clear()
	b.must("profile.remove", map[string]any{"id": first}, &l)
	if len(l.Accesses) != 0 || l.Active != "" {
		t.Fatalf("after removing the last: %+v", l)
	}
	b.rec.wait(5*time.Second, func(e event) bool { id, st, ok := profileChanged(e); return ok && id == "" && st == nil })
	b.fails("profile.state", nil, "not_enrolled")
	b.fails("vpn.config", nil, "not_enrolled")
}

// An invite of a network whose stored access has ended (revoked) replaces
// that access instead of adding one; a refused invite leaves the stored
// accesses as they were.
func TestProfileAcceptEnded(t *testing.T) {
	n := newNetwork(t, "fam", "vps.example")
	_, link1 := n.invite("phone")
	tablet, link2 := n.invite("tablet")
	_, used := n.invite("used")
	openCore(t, filepath.Join(t.TempDir(), "other"), newKey(), n.node, "").must("profile.accept", map[string]any{"link": used}, nil)

	b := openCore(t, filepath.Join(t.TempDir(), "client"), newKey(), n.node, "")
	b.must("profile.accept", map[string]any{"link": link1}, nil)
	var l accessList
	b.must("profile.list", nil, &l)
	id := l.Active
	b.fails("profile.accept", map[string]any{"link": used}, "invite_used")
	if b.must("profile.list", nil, &l); len(l.Accesses) != 1 || l.Active != id {
		t.Fatalf("after a refused accept: %+v", l)
	}

	// Another device of the same network while this one works: added.
	b.must("profile.accept", map[string]any{"link": link2}, nil)
	if b.must("profile.list", nil, &l); len(l.Accesses) != 2 {
		t.Fatalf("second device of the network: %+v", l)
	}
	b.must("profile.remove", map[string]any{"id": l.Active}, nil)

	// The phone is revoked: a new invite of the network replaces it.
	n.a.must("device.revoke", map[string]any{"device": "phone"}, nil)
	var ps profileState
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "revoked" {
		t.Fatalf("after revoke: %+v", ps)
	}
	_, link3 := n.invite("phone2")
	b.must("profile.accept", map[string]any{"link": link3}, &ps)
	if b.must("profile.list", nil, &l); len(l.Accesses) != 1 || l.Active != id || ps.Status.State != "active" || ps.DeviceID == tablet {
		t.Fatalf("replacing the ended access: %+v %+v", l, ps)
	}
}

// A renamed network (cluster.rename) reaches the apps of the network with
// their next refresh: the cluster settings record comes with the profile.
func TestClusterRenameReachesApps(t *testing.T) {
	n := newNetwork(t, "kvn", "vps.example")
	_, link := n.invite("phone")
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	var ps profileState
	b.must("profile.accept", map[string]any{"link": link}, &ps)
	var ci clusterInfo
	n.a.must("cluster.rename", map[string]any{"name": "Дача"}, &ci)
	if ci.Name != "Дача" {
		t.Fatalf("cluster.rename: %+v", ci)
	}
	if cfg, _ := n.a.admin().Home.Config(); cfg.ClusterName != "Дача" {
		t.Fatalf("config: %+v", cfg)
	}
	b.must("profile.state", nil, &ps)
	if ps.ClusterName != "kvn" {
		t.Fatalf("before the refresh: %+v", ps)
	}
	b.must("profile.refresh", nil, &ps)
	if ps.ClusterName != "Дача" {
		t.Fatalf("after the refresh: %+v", ps)
	}
	var cfg struct {
		Profile struct {
			Name string `json:"name"`
		} `json:"profile"`
	}
	if b.must("vpn.config", nil, &cfg); cfg.Profile.Name != "Дача" {
		t.Fatalf("vpn.config: %+v", cfg)
	}
	var l accessList
	if b.must("profile.list", nil, &l); l.Accesses[0].State.ClusterName != "Дача" {
		t.Fatalf("profile.list: %+v", l)
	}
	n.a.fails("cluster.rename", map[string]any{"name": ""}, "bad_request")
	empty := openCore(t, filepath.Join(t.TempDir(), "none"), newKey(), nil, "")
	empty.fails("cluster.rename", map[string]any{"name": "x"}, "not_initialized")
}
