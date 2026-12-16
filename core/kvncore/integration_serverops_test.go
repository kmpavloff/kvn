//go:build integration

// End-to-end test of the admin's server operations (docs/M3.md, 7 and
// 11, step M3.5) through the cores' Call, against four Docker "VPS" nodes
// of one cluster that exchange records inside VLESS, with a client core
// that enrolled through vps3 running the engine in proxy mode:
//
//  1. vps3 retiring, then excluded: still a candidate, then dropped from
//     the client's profile and the VPN running through it moves off
//     (reason "profile"); vps4 joins;
//  2. vps3 stopped and removed: the others converge without it, its
//     traffic still counts, the app that enrolled through it keeps access
//     on the others; vps3 comes back, is told by a neighbour that it was
//     removed and stops serving;
//  3. server.upgrade of all servers with a newer agent, one by one with
//     the wait for the neighbours, traffic after; an older agent is then
//     refused (agent_newer);
//  4. every admin key lost: a new admin core recovers vps1 and vps2 in one
//     operation; the client core follows the new root (two nodes announce
//     it) and keeps its traffic; vps4 is recovered later from the same
//     home onto the same root;
//  5. vps2 removed as compromised: vps1 drops its counters, the client
//     moves off it.
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationCoreServerOps -v -timeout 40m ./kvncore
package kvncore

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/sshx"
)

// itBlockVLESS makes the node's VLESS port refuse connections (true) or
// accept them again.
func itBlockVLESS(t *testing.T, v *itVPS, block bool) {
	t.Helper()
	itSh("", "docker", "exec", v.container, "nft", "delete", "table", "inet", "kvnit")
	if !block {
		return
	}
	itMustSh(t, fmt.Sprintf(`table inet kvnit {
	chain in {
		type filter hook input priority -10;
		tcp dport %d reject with tcp reset
	}
}
`, v.vlessPort), "docker", "exec", "-i", v.container, "nft", "-f", "-")
}

// itBuildAgent builds the agent for the Docker host into dir with the
// given version.
func itBuildAgent(t *testing.T, dir, ver string) {
	t.Helper()
	arch := strings.TrimSpace(itMustSh(t, "", "docker", "info", "--format", "{{.Architecture}}"))
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-X kvn/internal/version.Version="+ver,
		"-o", filepath.Join(dir, "kvn-agent-linux-"+goarch), "./cmd/kvn-agent")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent %s: %v\n%s", ver, err, out)
	}
}

func itHealth(v *itVPS) *agentapi.Health {
	var h agentapi.Health
	if itAgentGet(v, "/v1/health", &h) != nil {
		return nil
	}
	return &h
}

// itNodeUsage: the node's counters, "node/device" -> up+down (this month).
func itNodeUsage(v *itVPS) map[string]uint64 {
	var resp agentapi.UsageResponse
	if itAgentGet(v, "/v1/usage", &resp) != nil {
		return nil
	}
	out := map[string]uint64{}
	for _, e := range resp.Entries {
		out[e.Node+"/"+e.Device] += e.Up + e.Down
	}
	return out
}

type itClientState struct {
	ClusterID     string     `json:"cluster_id"`
	RootChangedAt *time.Time `json:"root_changed_at"`
	Status        struct {
		State string `json:"state"`
	} `json:"status"`
	Nodes []struct {
		ID, Name string
	} `json:"nodes"`
}

func TestIntegrationCoreServerOps(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	agentDir, xrayDir := itAgents(t)
	network := "kvn-it-net-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network), itStartVPSOn(t, network), itStartVPSOn(t, network)}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager", "-o", "short-precise", "-n", "150")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})
	names := []string{"vps1", "vps2", "vps3", "vps4"}
	addServer := func(a *testCore, i int) {
		t.Helper()
		v := vps[i]
		password := itRandHex(16)
		itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		start := time.Now()
		_, end := a.runOp("server.add", map[string]any{"host": "127.0.0.1", "port": v.sshPort, "name": names[i],
			"vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
		if o := decodeEnd(t, end); o.Error != nil {
			t.Fatalf("server.add %s: %s: %s", names[i], o.Error.Code, o.Error.Message)
		}
		t.Logf("server.add %s took %s", names[i], time.Since(start).Round(time.Second))
	}

	// The admin app with three servers.
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: t.TempDir() + "/admin", AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "ops-it"}, nil)
	// Three servers now (an invite lists at most three), vps4 later.
	for i := range 3 {
		addServer(a, i)
	}
	itWire(t, vps)
	allInSync := func(n int, nodes ...*itVPS) func() bool {
		return func() bool {
			for _, v := range nodes {
				if !itInSync(v, n) {
					return false
				}
			}
			return true
		}
	}
	// inSyncWith: v's last rounds with the named neighbours succeeded in
	// sync (other neighbours may be in another cluster).
	inSyncWith := func(v *itVPS, peers ...string) bool {
		h := itHealth(v)
		if h == nil {
			return false
		}
		ok := 0
		for _, p := range h.Peers {
			for _, n := range peers {
				if p.Name == n && p.InSync && p.Error == "" {
					ok++
				}
			}
		}
		return ok == len(peers)
	}
	itEventually(t, 2*time.Minute, "three nodes in sync", allInSync(2, vps[:3]...))
	var servers struct {
		Servers []struct {
			Name   string `json:"name"`
			NodeID string `json:"node_id"`
		} `json:"servers"`
	}
	a.must("server.list", nil, &servers)
	nodeID := map[string]string{}
	for _, s := range servers.Servers {
		nodeID[s.Name] = s.NodeID
	}
	sid := func(name string) string { return "vless:" + nodeID[name] }

	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

	// The client app enrolls through vps3: the others do not answer
	// clients for the moment.
	itBlockVLESS(t, vps[0], true)
	itBlockVLESS(t, vps[1], true)
	brec := newRecorder(t)
	bcfg, _ := json.Marshal(config{BaseDir: t.TempDir() + "/client"})
	bcore, err := Open(string(bcfg), newKey(), brec)
	if err != nil {
		t.Fatal(err)
	}
	b := &testCore{Core: bcore, t: t, rec: brec}
	t.Cleanup(bcore.Close)
	b.must("profile.accept", map[string]any{"link": dev.Invite.Link}, nil)
	itBlockVLESS(t, vps[0], false)
	itBlockVLESS(t, vps[1], false)
	socks := fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	var st vpnState
	b.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": socks, "stats_interval_sec": -1}, &st)
	if st.Server == nil || st.Server.ID != sid("vps3") {
		t.Fatalf("the VPN does not start on vps3, where the app enrolled: %+v", st.Server)
	}
	b.must("vpn.monitor", map[string]any{"foreground": true}, nil)
	proxy := &url.URL{Scheme: "socks5h", Host: socks}
	itWaitAccess(t, proxy, true, "after vpn.start")
	const size = 3_000_000
	download := func(what string) {
		t.Helper()
		if got, err := itGet(proxy, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), 60*time.Second); err != nil || got != size {
			t.Fatalf("download %s: %d bytes, %v", what, got, err)
		}
	}
	download("through vps3")
	itEventually(t, 90*time.Second, "vps1 and vps2 hold vps3's counter and the enrollment", func() bool {
		for _, v := range vps[:2] {
			if itNodeUsage(v)[nodeID["vps3"]+"/"+dev.DeviceID] < size {
				return false
			}
		}
		return allInSync(2, vps[:3]...)()
	})
	refresh := func() itClientState {
		t.Helper()
		var s itClientState
		b.must("profile.refresh", nil, &s)
		return s
	}

	// 1. Draining, then disabled.
	var set struct{ Status string }
	a.must("server.set", map[string]any{"name": "vps3", "status": "draining"}, &set)
	if set.Status != "retiring" {
		t.Fatalf("server.set draining: %+v", set)
	}
	refresh()
	var list serversResult
	b.must("vpn.servers", nil, &list)
	// Still a candidate (the last one; the current server is listed
	// first, so the order says nothing here); no switch.
	if len(list.Servers) != 3 || list.Servers[0].ID != sid("vps3") || !list.Servers[0].Current {
		t.Fatalf("vpn.servers with vps3 retiring: %+v", list)
	}
	a.must("server.set", map[string]any{"name": "vps3", "status": "disabled"}, &set)
	refresh()
	itEventually(t, 60*time.Second, "the VPN leaves the excluded vps3", func() bool {
		for _, e := range b.serverEvents() {
			if e.Reason == "profile" && e.FromID == sid("vps3") {
				return true
			}
		}
		return false
	})
	b.must("vpn.servers", nil, &list)
	if len(list.Servers) != 2 {
		t.Fatalf("vpn.servers with vps3 excluded: %+v", list)
	}
	itWaitAccess(t, proxy, true, "after leaving vps3")
	b.must("vpn.state", nil, &st)
	t.Logf("the VPN moved to %s", st.Server.Name)

	// vps4 joins.
	addServer(a, 3)
	a.must("server.list", nil, &servers)
	for _, s := range servers.Servers {
		nodeID[s.Name] = s.NodeID
	}
	itWire(t, vps)
	itEventually(t, 2*time.Minute, "four nodes in sync", allInSync(3, vps...))
	live := []*itVPS{vps[0], vps[1], vps[3]}

	// 2. vps3 is down and removed.
	itMustSh(t, "", "docker", "stop", "-t", "1", vps[2].container)
	var rm struct {
		Uninstalled bool     `json:"uninstalled"`
		Warnings    []string `json:"warnings"`
	}
	a.must("server.remove", map[string]any{"name": "vps3"}, &rm)
	if rm.Uninstalled || len(rm.Warnings) != 1 || !strings.Contains(rm.Warnings[0], "not reachable") {
		t.Fatalf("server.remove of a stopped server: %+v", rm)
	}
	itEventually(t, 90*time.Second, "vps1, vps2 and vps4 in sync without vps3", allInSync(2, live...))
	usageRows := func(c *testCore) map[string]uint64 {
		var usage struct {
			Rows []struct {
				DeviceID string `json:"device_id"`
				Node     string `json:"node"`
				Up       uint64 `json:"up"`
				Down     uint64 `json:"down"`
			} `json:"rows"`
		}
		c.must("usage.list", nil, &usage)
		out := map[string]uint64{}
		for _, r := range usage.Rows {
			if r.DeviceID == dev.DeviceID {
				out[r.Node] += r.Up + r.Down
			}
		}
		return out
	}
	if u := usageRows(a); u["vps3 (removed)"] < size {
		t.Fatalf("usage after removing vps3: %v", u)
	}
	for _, v := range live {
		if itNodeUsage(v)[nodeID["vps3"]+"/"+dev.DeviceID] < size {
			t.Fatalf("%s lacks the removed node's counter", v.container)
		}
	}
	if s := refresh(); s.Status.State != "active" || len(s.Nodes) != 3 {
		t.Fatalf("profile after removing the node the app enrolled through: %+v", s)
	}
	itWaitAccess(t, proxy, true, "after removing vps3")
	// vps3 comes back and is told it was removed.
	itBack(t, vps[2])
	itWire(t, vps)
	itEventually(t, 90*time.Second, "vps3 stops serving after it hears of its removal", func() bool {
		h := itHealth(vps[2])
		return h != nil && len(h.Peers) == 0 && h.XrayUsers == 0
	})
	if out, _ := itSh("", "docker", "exec", vps[2].container, "sh", "-c", "journalctl -u kvn-agent --no-pager | grep -c 'was removed'"); strings.TrimSpace(out) == "0" {
		t.Logf("vps3's journal does not mention its removal")
	}
	for _, v := range live {
		if out, _ := itSh("", "docker", "exec", v.container, "sh", "-c", "journalctl -u kvn-agent --no-pager | grep 'removed node called in' | tail -n 2"); out != "" {
			t.Logf("%s: %s", v.container, strings.TrimSpace(out))
		}
	}

	// 3. A newer agent for every server, one by one.
	itBuildAgent(t, agentDir, "0.1.0-dev.2")
	start := time.Now()
	id, end := a.runOp("server.upgrade", map[string]any{"all": true}, 15*time.Minute)
	if o := decodeEnd(t, end); o.Error != nil {
		t.Fatalf("server.upgrade: %s: %s", o.Error.Code, o.Error.Message)
	}
	t.Logf("server.upgrade of vps1, vps2 and vps4 took %s", time.Since(start).Round(time.Second))
	var order []string
	for _, e := range opEvents(a.rec.all(), id) {
		var p struct {
			Step *struct{ Step, Status, Server, Message string } `json:"step"`
		}
		json.Unmarshal(e.Data, &p)
		if p.Step != nil && (p.Step.Step == "agent" || p.Step.Step == "peers") && p.Step.Status != "running" && p.Step.Status != "progress" {
			order = append(order, p.Step.Server+"/"+p.Step.Step+":"+p.Step.Status)
			t.Logf("  %s %s %s: %s", p.Step.Server, p.Step.Step, p.Step.Status, p.Step.Message)
		}
	}
	if strings.Join(order, ",") != "vps1/agent:done,vps1/peers:done,vps2/agent:done,vps2/peers:done,vps4/agent:done,vps4/peers:done" {
		t.Fatalf("upgrade order: %v", order)
	}
	for _, v := range live {
		if h := itHealth(v); h == nil || h.AgentVersion != "0.1.0-dev.2" {
			t.Fatalf("%s after the upgrade: %+v", v.container, h)
		}
	}
	itWaitAccess(t, proxy, true, "after the upgrade")
	download("after the upgrade")
	// The older agent is not put over the newer one.
	itBuildAgent(t, agentDir, "0.1.0-dev")
	_, end = a.runOp("server.upgrade", map[string]any{"names": []string{"vps1"}}, 5*time.Minute)
	if o := decodeEnd(t, end); o.Error == nil || o.Error.Code != "agent_newer" {
		t.Fatalf("older agent: %s", end.Raw)
	}

	// 4. Every admin key is lost: recovery of both servers at once, with
	// the admin's own key that the hoster installed.
	keyPEM, keyLine, err := sshx.GenerateKey("me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range live {
		itMustSh(t, string(keyLine)+"\n", "docker", "exec", "-i", v.container, "sh", "-c", "cat >> /root/.ssh/authorized_keys")
	}
	rec2 := newRecorder(t)
	cfg2, _ := json.Marshal(config{BaseDir: t.TempDir() + "/admin2", AgentDir: agentDir, XrayDir: xrayDir})
	core2, err := Open(string(cfg2), newKey(), rec2)
	if err != nil {
		t.Fatal(err)
	}
	a2 := &testCore{Core: core2, t: t, rec: rec2}
	t.Cleanup(core2.Close)
	before, _ := json.Marshal(refresh())
	var oldState itClientState
	json.Unmarshal(before, &oldState)
	start = time.Now()
	_, end = a2.runOp("cluster.recover", map[string]any{"hosts": []map[string]any{
		{"host": "127.0.0.1", "port": vps[0].sshPort, "identity_pem": string(keyPEM)},
		{"host": "127.0.0.1", "port": vps[1].sshPort, "identity_pem": string(keyPEM)},
	}}, 10*time.Minute)
	o := decodeEnd(t, end)
	if o.Error != nil {
		t.Fatalf("cluster.recover: %s: %s", o.Error.Code, o.Error.Message)
	}
	var recovered struct {
		ClusterID    string `json:"cluster_id"`
		OldClusterID string `json:"old_cluster_id"`
		Servers      []struct {
			Name string `json:"name"`
		} `json:"servers"`
		Others []string `json:"others"`
	}
	json.Unmarshal(o.Result, &recovered)
	t.Logf("recovery of two servers took %s: %s", time.Since(start).Round(time.Second), o.Result)
	if len(recovered.Servers) != 2 || len(recovered.Others) != 1 || recovered.Others[0] != "vps4" || recovered.OldClusterID != oldState.ClusterID ||
		recovered.ClusterID == oldState.ClusterID {
		t.Fatalf("recovery result: %s", o.Result)
	}
	// cluster.state names the server still to recover (docs/CORE-API.md).
	var rs struct {
		Recovery *struct {
			OldClusterID string   `json:"old_cluster_id"`
			Unrecovered  []string `json:"unrecovered"`
		} `json:"recovery"`
	}
	a2.must("cluster.state", nil, &rs)
	if rs.Recovery == nil || rs.Recovery.OldClusterID != oldState.ClusterID || len(rs.Recovery.Unrecovered) != 1 || rs.Recovery.Unrecovered[0] != "vps4" {
		t.Fatalf("cluster.state after the recovery: %+v", rs.Recovery)
	}
	itEventually(t, 2*time.Minute, "the recovered servers exchange again", func() bool {
		return inSyncWith(vps[0], "vps2") && inSyncWith(vps[1], "vps1")
	})
	// The client follows the new root: both nodes announce it.
	var s itClientState
	itEventually(t, 60*time.Second, "the client follows the new root", func() bool {
		s = refresh()
		return s.ClusterID == recovered.ClusterID
	})
	if s.RootChangedAt == nil || s.Status.State != "active" {
		t.Fatalf("client after the root change: %+v", s)
	}
	itWaitAccess(t, proxy, true, "after the recovery")
	if u := usageRows(a2); u["vps3 (removed)"] < size {
		t.Fatalf("the removed node's traffic after the recovery: %v", u)
	}
	// vps4, not reachable for the first recovery, joins the same new root
	// later from the same home.
	_, end = a2.runOp("cluster.recover", map[string]any{"hosts": []map[string]any{
		{"host": "127.0.0.1", "port": vps[3].sshPort, "identity_pem": string(keyPEM)},
	}}, 10*time.Minute)
	o = decodeEnd(t, end)
	var later struct {
		ClusterID string `json:"cluster_id"`
		Servers   []struct {
			Name string `json:"name"`
		} `json:"servers"`
		Others []string `json:"others"`
	}
	json.Unmarshal(o.Result, &later)
	if o.Error != nil || later.ClusterID != recovered.ClusterID || len(later.Servers) != 1 || later.Servers[0].Name != "vps4" || len(later.Others) != 0 {
		t.Fatalf("later recovery of vps4: %s", end.Raw)
	}
	itEventually(t, 2*time.Minute, "the three servers in sync on the new root", allInSync(2, live...))
	rs.Recovery = nil
	a2.must("cluster.state", nil, &rs)
	if rs.Recovery == nil || len(rs.Recovery.Unrecovered) != 0 {
		t.Fatalf("cluster.state after vps4 joined: %+v", rs.Recovery)
	}

	// 5. vps2 removed as compromised: first some traffic through it.
	b.must("vpn.select", map[string]any{"server": sid("vps2")}, nil)
	itEventually(t, 30*time.Second, "the VPN on vps2", func() bool {
		b.must("vpn.state", nil, &st)
		return st.Server != nil && st.Server.ID == sid("vps2")
	})
	itWaitAccess(t, proxy, true, "through vps2")
	download("through vps2")
	itEventually(t, 90*time.Second, "vps1 holds vps2's counter", func() bool {
		return itNodeUsage(vps[0])[nodeID["vps2"]+"/"+dev.DeviceID] >= size
	})
	b.must("vpn.select", map[string]any{"server": ""}, nil)
	var rm2 struct {
		Compromised bool `json:"compromised"`
		Uninstalled bool `json:"uninstalled"`
		Devices     int  `json:"devices"`
	}
	a2.must("server.remove", map[string]any{"name": "vps2", "compromised": true}, &rm2)
	if !rm2.Compromised || !rm2.Uninstalled || rm2.Devices != 1 {
		t.Fatalf("compromised removal: %+v", rm2)
	}
	itEventually(t, 30*time.Second, "vps1 drops vps2's counters", func() bool {
		u := itNodeUsage(vps[0])
		if u == nil {
			return false
		}
		for k := range u {
			if strings.HasPrefix(k, nodeID["vps2"]+"/") {
				return false
			}
		}
		return true
	})
	if u := usageRows(a2); u["vps2"] != 0 || u["vps3 (removed)"] < size {
		t.Fatalf("usage after the compromised removal: %v", u)
	}
	refresh()
	itEventually(t, 60*time.Second, "the VPN leaves vps2", func() bool {
		b.must("vpn.state", nil, &st)
		return st.Server != nil && st.Server.ID != sid("vps2")
	})
	itWaitAccess(t, proxy, true, "after the compromised removal")
	b.must("vpn.stop", nil, nil)
	t.Logf("vpn.server events: %+v", b.serverEvents())
}
