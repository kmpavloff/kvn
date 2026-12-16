//go:build integration

// End-to-end test of server choice and failover in the app core
// (docs/M3.md, 6 and 10), through Call only, against two Docker "VPS"
// nodes of one cluster that exchange records inside VLESS: the client
// core runs the engine in proxy mode; the container of the node it runs
// is stopped — the core moves to the other node (vpn.server "failover")
// and traffic flows through it (that node's usage counter grows); the
// stopped node comes back — the core stays where it is; a pinned server
// that stops — "down", no switch; automatic again — it moves; the client
// is paused — no switch, access lost.
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationCoreFailover -v -timeout 30m ./kvncore
package kvncore

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kvn/internal/agentapi"
)

// itSleepGuard reports, when the test fails, that this machine slept
// while it ran (the Docker VM's clock lags after a sleep, so nodes refuse
// signed requests as stale): such a failure says nothing about the code.
func itSleepGuard(t *testing.T) {
	start := time.Now()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		now := time.Now()
		if slept := now.Round(0).Sub(start.Round(0)) - now.Sub(start); slept > 30*time.Second {
			t.Logf("NOTE: this machine slept for about %s during the test; the Docker VM's clock lags after a sleep, "+
				"so this failure is most likely not the code's", slept.Round(time.Second))
		}
	})
}

func itNodeIP(t *testing.T, v *itVPS) string {
	t.Helper()
	ip := strings.TrimSpace(itMustSh(t, "", "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", v.container))
	if ip == "" {
		t.Fatalf("%s has no address", v.container)
	}
	return ip
}

// itWire makes 127.0.0.1:<VLESS port of node j> inside node i lead to
// node j on the Docker network (docs/M3.md, 10). Run again after a
// container restart.
func itWire(t *testing.T, nodes []*itVPS) {
	t.Helper()
	ips := make([]string, len(nodes))
	for i, v := range nodes {
		ips[i] = itNodeIP(t, v)
	}
	for i, v := range nodes {
		var dnat, peers []string
		for j, w := range nodes {
			if j != i {
				dnat = append(dnat, fmt.Sprintf("\t\tip daddr 127.0.0.1 tcp dport %d dnat to %s:%d", w.vlessPort, ips[j], w.vlessPort))
				peers = append(peers, ips[j])
			}
		}
		itMustSh(t, "", "docker", "exec", v.container, "sh", "-c",
			"sysctl -qw net.ipv4.conf.all.route_localnet=1 net.ipv4.conf.eth0.route_localnet=1")
		itSh("", "docker", "exec", v.container, "nft", "delete", "table", "ip", "kvnit_peers")
		itMustSh(t, fmt.Sprintf(`table ip kvnit_peers {
	chain out {
		type nat hook output priority -100; policy accept;
%s
	}
	chain post {
		type nat hook postrouting priority 100; policy accept;
		ip daddr { %s } masquerade
	}
}
`, strings.Join(dnat, "\n"), strings.Join(peers, ", ")), "docker", "exec", "-i", v.container, "nft", "-f", "-")
	}
}

func itAgentGet(v *itVPS, path string, out any) error {
	script := fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/7070 && printf 'GET %%s HTTP/1.0\r\n\r\n' %q >&3 && cat <&3`, path)
	o, err := itSh("", "docker", "exec", v.container, "bash", "-c", script)
	if err != nil {
		return fmt.Errorf("%v: %s", err, o)
	}
	i := strings.Index(o, "\r\n\r\n")
	if i < 0 || !strings.HasPrefix(o, "HTTP/1.0 200") && !strings.HasPrefix(o, "HTTP/1.1 200") {
		return fmt.Errorf("agent answered: %.200s", o)
	}
	return json.Unmarshal([]byte(o[i+4:]), out)
}

func itInSync(v *itVPS, n int) bool {
	var h agentapi.Health
	if itAgentGet(v, "/v1/health", &h) != nil || len(h.Peers) != n {
		return false
	}
	for _, p := range h.Peers {
		if !p.InSync || p.Error != "" {
			return false
		}
	}
	return true
}

func itEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > timeout {
			t.Fatalf("%s: not within %s", what, timeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
	d := time.Since(start)
	t.Logf("%s: after %s", what, d.Round(100*time.Millisecond))
	return d
}

func itBack(t *testing.T, v *itVPS) {
	t.Helper()
	itMustSh(t, "", "docker", "start", v.container)
	itEventually(t, 90*time.Second, v.container+" is back", func() bool {
		out, _ := itSh("", "docker", "exec", v.container, "systemctl", "is-active", "ssh.service", "kvn-agent.service", "kvn-xray.service")
		return strings.Count(out, "active") == 3 && !strings.Contains(out, "inactive")
	})
}

func TestIntegrationCoreFailover(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	agentDir, xrayDir := itAgents(t)
	network := "kvn-it-net-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network)}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager", "-o", "short-precise", "-n", "200")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})

	// The admin app: two servers.
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: t.TempDir() + "/admin", AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "failover-it"}, nil)
	for i, v := range vps {
		password := itRandHex(16)
		itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		start := time.Now()
		_, end := a.runOp("server.add", map[string]any{"host": "127.0.0.1", "port": v.sshPort, "name": fmt.Sprintf("vps%d", i+1),
			"vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
		if o := decodeEnd(t, end); o.Error != nil {
			t.Fatalf("server.add vps%d: %s: %s", i+1, o.Error.Code, o.Error.Message)
		}
		t.Logf("server.add vps%d took %s", i+1, time.Since(start).Round(time.Second))
	}
	itWire(t, vps)
	itEventually(t, 2*time.Minute, "both nodes in sync", func() bool { return itInSync(vps[0], 1) && itInSync(vps[1], 1) })
	var servers struct {
		Servers []struct {
			NodeID    string `json:"node_id"`
			VLESSPort int    `json:"vless_port"`
		} `json:"servers"`
	}
	a.must("server.list", nil, &servers)
	byID := map[string]*itVPS{}
	for _, s := range servers.Servers {
		for _, v := range vps {
			if v.vlessPort == s.VLESSPort {
				byID["vless:"+s.NodeID] = v
			}
		}
	}
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

	// The client app.
	brec := newRecorder(t)
	bcfg, _ := json.Marshal(config{BaseDir: t.TempDir() + "/client"})
	bcore, err := Open(string(bcfg), newKey(), brec)
	if err != nil {
		t.Fatal(err)
	}
	b := &testCore{Core: bcore, t: t, rec: brec}
	t.Cleanup(bcore.Close)
	b.must("profile.accept", map[string]any{"link": dev.Invite.Link}, nil)
	var list serversResult
	b.must("vpn.servers", map[string]any{"probe": true}, &list)
	if len(list.Servers) != 2 || list.Servers[0].State != "up" || list.Servers[1].State != "up" {
		t.Fatalf("vpn.servers: %+v", list)
	}
	t.Logf("checked: %s %d ms, %s %d ms", list.Servers[0].Name, list.Servers[0].LatencyMs, list.Servers[1].Name, list.Servers[1].LatencyMs)
	socks := fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	var st vpnState
	b.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": socks, "stats_interval_sec": -1}, &st)
	b.must("vpn.monitor", map[string]any{"foreground": true}, nil)
	proxy := &url.URL{Scheme: "socks5h", Host: socks}
	itWaitAccess(t, proxy, true, "after vpn.start")
	first := st.Server.ID
	other := list.Servers[0].ID
	if other == first {
		other = list.Servers[1].ID
	}
	if byID[first] == nil || byID[other] == nil {
		t.Fatalf("servers %v, containers %v", first, byID)
	}
	nameOf := map[string]string{}
	for _, s := range list.Servers {
		nameOf[s.ID] = s.Name
	}
	// usage.list names the node by its server name.
	usageOf := func(server string) uint64 {
		var usage struct {
			Rows []struct {
				DeviceID string `json:"device_id"`
				Node     string `json:"node"`
				Up       uint64 `json:"up"`
				Down     uint64 `json:"down"`
			} `json:"rows"`
		}
		a.must("usage.list", nil, &usage)
		var n uint64
		for _, r := range usage.Rows {
			if r.DeviceID == dev.DeviceID && r.Node == nameOf[server] {
				n += r.Up + r.Down
			}
		}
		return n
	}
	failovers := func() []serverInfo {
		var out []serverInfo
		for _, e := range b.serverEvents() {
			if e.Reason == "failover" {
				out = append(out, e)
			}
		}
		return out
	}

	// Apps keep opening connections, as on a phone: the engine notices
	// failing ones at once.
	var stopTraffic atomic.Bool
	t.Cleanup(func() { stopTraffic.Store(true) })
	go func() {
		for !stopTraffic.Load() {
			itGet(proxy, "https://www.google.com/generate_204", 5*time.Second)
			time.Sleep(2 * time.Second)
		}
	}()

	// 1. The current node stops: the core moves to the other.
	before := usageOf(other)
	stoppedAt := time.Now()
	itMustSh(t, "", "docker", "stop", "-t", "1", byID[first].container)
	itEventually(t, 90*time.Second, "failover after the node stopped", func() bool {
		f := failovers()
		return len(f) == 1 && f[0].ID == other && f[0].FromID == first
	})
	t.Logf("failover: %s after docker stop", time.Since(stoppedAt).Round(100*time.Millisecond))
	itWaitAccess(t, proxy, true, "after failover")
	b.must("vpn.state", nil, &st)
	if st.Server.ID != other || st.Server.Reason != "failover" || st.State != "running" {
		t.Fatalf("after failover: %+v", st)
	}
	const size = 3_000_000
	if got, err := itGet(proxy, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), 60*time.Second); err != nil || got != size {
		t.Fatalf("download after failover: %d bytes, %v", got, err)
	}
	itEventually(t, 60*time.Second, "the other node counts the download", func() bool { return usageOf(other) >= before+size })

	// 2. The node comes back: no return to it.
	itBack(t, byID[first])
	itWire(t, vps)
	itEventually(t, 90*time.Second, "nodes in sync again", func() bool { return itInSync(vps[0], 1) && itInSync(vps[1], 1) })
	for end := time.Now().Add(75 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		b.must("vpn.state", nil, &st)
		if st.Server.ID != other || len(failovers()) != 1 {
			t.Fatalf("moved back: %+v", st.Server)
		}
	}

	// 3. Pinned to the current node, which stops: no link, no switch.
	b.must("vpn.select", map[string]any{"server": other}, &st)
	if !st.Server.Pinned || st.Server.ID != other {
		t.Fatalf("pin: %+v", st.Server)
	}
	itMustSh(t, "", "docker", "stop", "-t", "1", byID[other].container)
	itEventually(t, 90*time.Second, "link down while pinned", func() bool {
		b.must("vpn.state", nil, &st)
		return st.Link == "down"
	})
	for end := time.Now().Add(70 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		b.must("vpn.state", nil, &st)
		if st.Server.ID != other || len(failovers()) != 1 {
			t.Fatalf("left a pinned server: %+v", st.Server)
		}
	}
	// Automatic again: the link is down, so it moves now.
	selected := time.Now()
	b.must("vpn.select", map[string]any{"server": ""}, nil)
	itEventually(t, 60*time.Second, "failover after automatic was chosen", func() bool { return len(failovers()) == 2 })
	t.Logf("moved %s after automatic was chosen", time.Since(selected).Round(100*time.Millisecond))
	itWaitAccess(t, proxy, true, "after the second failover")
	itBack(t, byID[other])
	itWire(t, vps)
	itEventually(t, 90*time.Second, "nodes in sync before the pause", func() bool { return itInSync(vps[0], 1) && itInSync(vps[1], 1) })

	// 4. Paused: access lost, no switch.
	nEvents := len(b.serverEvents())
	a.must("client.pause", map[string]any{"client": "alice"}, nil)
	b.rec.wait(90*time.Second, func(e event) bool {
		var d struct {
			State profileState `json:"state"`
		}
		return e.Type == "profile.changed" && json.Unmarshal(e.Data, &d) == nil && d.State.Status.State == "paused"
	})
	itEventually(t, 60*time.Second, "link down after the pause", func() bool {
		b.must("vpn.state", nil, &st)
		return st.Link == "down"
	})
	time.Sleep(30 * time.Second)
	if n := len(b.serverEvents()); n != nEvents {
		t.Fatalf("switched after the pause: %+v", b.serverEvents()[nEvents:])
	}
	b.must("vpn.stop", nil, nil)
	t.Logf("vpn.server events: %+v", b.serverEvents())
}
