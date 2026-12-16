//go:build integration

// TestIntegrationCluster: three "VPS" containers in one cluster exchange
// records with each other inside VLESS + Reality (docs/M3.md, 3), with the
// real provisioner, agents and xray:
//
//   - a record written while a node is stopped reaches it after it starts,
//     from its neighbours, within 40 s;
//   - with the admin reaching only node 1, a pause reaches node 2 through
//     node 1 and cuts a download open through node 2;
//   - a node cut off from the others (the admin still reaching node 1)
//     misses the change, the status shows it, and gets it within 40 s
//     after the partition ends;
//   - node reports (M3.2): with a 10 MB quota, ~6 MB through node 1 and
//     ~6 MB through node 2 close access on both within 40 s; "kvn usage"
//     is the same from either node alone; a node the admin cannot reach is
//     shown in "kvn server status" from its report held by a neighbour.
//
// The nodes' records name 127.0.0.1 and the published VLESS port (as for
// the admin and the clients on this machine), so in each container the
// test redirects 127.0.0.1:<neighbour's port> to the neighbour's address on
// the Docker network (DNAT, route_localnet and masquerade); see
// docs/M3.md, 10.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/vless"
)

// nodeIP is the container's address on its Docker network.
func nodeIP(t *testing.T, v *vps) string {
	t.Helper()
	ip := strings.TrimSpace(mustSh(t, "", "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", v.container))
	if ip == "" {
		t.Fatalf("%s has no address", v.container)
	}
	return ip
}

// nft loads an nftables script in a container.
func nft(t *testing.T, v *vps, script string) {
	t.Helper()
	mustSh(t, script, "docker", "exec", "-i", v.container, "nft", "-f", "/dev/stdin")
}

// dropTable removes a test table (if present).
func dropTable(t *testing.T, v *vps, family, name string) {
	t.Helper()
	sh(t, "", "docker", "exec", v.container, "nft", "delete", "table", family, name)
}

// wireCluster makes 127.0.0.1:<port of node j> inside node i lead to node
// j on the Docker network. Run again after a container restart (the rules
// live in its network namespace, and its address may change).
func wireCluster(t *testing.T, nodes []*vps) {
	t.Helper()
	ips := make([]string, len(nodes))
	for i, v := range nodes {
		ips[i] = nodeIP(t, v)
	}
	for i, v := range nodes {
		var dnat, peers []string
		for j, w := range nodes {
			if j != i {
				dnat = append(dnat, fmt.Sprintf("\t\tip daddr 127.0.0.1 tcp dport %d dnat to %s:%d", w.vlessPort, ips[j], w.vlessPort))
				peers = append(peers, ips[j])
			}
		}
		mustSh(t, "", "docker", "exec", v.container, "sh", "-c",
			"sysctl -qw net.ipv4.conf.all.route_localnet=1 net.ipv4.conf.eth0.route_localnet=1")
		dropTable(t, v, "ip", "kvnit_peers")
		nft(t, v, fmt.Sprintf(`table ip kvnit_peers {
	chain out {
		type nat hook output priority -100; policy accept;
%s
	}
	chain post {
		type nat hook postrouting priority 100; policy accept;
		ip daddr { %s } masquerade
	}
}
`, strings.Join(dnat, "\n"), strings.Join(peers, ", ")))
	}
}

// blockSSH makes the admin unable to reach a node (new SSH connections are
// dropped); unblockSSH lifts it.
func blockSSH(t *testing.T, v *vps) {
	t.Helper()
	nft(t, v, "table inet kvnit_ssh {\n\tchain in {\n\t\ttype filter hook input priority -20; policy accept;\n\t\ttcp dport 22 reject with tcp reset\n\t}\n}\n")
}

func unblockSSH(t *testing.T, v *vps) { dropTable(t, v, "inet", "kvnit_ssh") }

// partition drops everything node v receives from the other nodes (so
// also the answers to its own calls); heal lifts it.
func partition(t *testing.T, v *vps, others []*vps) {
	t.Helper()
	var ips []string
	for _, o := range others {
		ips = append(ips, nodeIP(t, o))
	}
	nft(t, v, fmt.Sprintf("table inet kvnit_part {\n\tchain in {\n\t\ttype filter hook input priority -20; policy accept;\n\t\tip saddr { %s } drop\n\t}\n}\n",
		strings.Join(ips, ", ")))
}

func heal(t *testing.T, v *vps) { dropTable(t, v, "inet", "kvnit_part") }

// agentCall calls the agent's admin API inside the container (bash's
// /dev/tcp: the image has no curl), not through the admin, so nothing is
// delivered on the way.
func agentCall(t *testing.T, v *vps, method, path, body string, out any) error {
	t.Helper()
	script := fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/7070 && printf '%%s %%s HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: %%s\r\n\r\n%%s' %q %q %q %q >&3 && cat <&3`,
		method, path, fmt.Sprint(len(body)), body)
	cmd := exec.Command("docker", "exec", v.container, "bash", "-c", script)
	var o bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &o
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, o.String())
	}
	resp := o.String()
	i := strings.Index(resp, "\r\n\r\n")
	if i < 0 || !strings.HasPrefix(resp, "HTTP/1.0 200") && !strings.HasPrefix(resp, "HTTP/1.1 200") {
		return fmt.Errorf("agent answered: %.200s", resp)
	}
	return json.Unmarshal([]byte(resp[i+4:]), out)
}

// nodeClient returns the status of the client named name in the node's
// replica ("" if it has none).
func nodeClient(t *testing.T, v *vps, name string) string {
	t.Helper()
	var sr agentapi.SyncResponse
	if err := agentCall(t, v, "POST", "/v1/sync", `{"digest":{}}`, &sr); err != nil {
		t.Logf("%s: %v", v.container, err)
		return ""
	}
	for _, r := range sr.Missing {
		var c model.Client
		if r.Kind == model.KindClient && !r.Deleted && json.Unmarshal(r.Payload, &c) == nil && c.Name == name {
			return c.Status
		}
	}
	return ""
}

func nodeHealth(t *testing.T, v *vps) *agentapi.Health {
	t.Helper()
	var h agentapi.Health
	if err := agentCall(t, v, "GET", "/v1/health", "", &h); err != nil {
		t.Logf("%s: %v", v.container, err)
		return nil
	}
	return &h
}

// peerOK reports whether the node's last round with every neighbour
// succeeded in sync.
func peerOK(h *agentapi.Health, n int) bool {
	if h == nil || len(h.Peers) != n {
		return false
	}
	for _, p := range h.Peers {
		if !p.InSync || p.Error != "" {
			return false
		}
	}
	return true
}

func peerOf(h *agentapi.Health, name string) agentapi.PeerStatus {
	if h != nil {
		for _, p := range h.Peers {
			if p.Name == name {
				return p
			}
		}
	}
	return agentapi.PeerStatus{}
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > timeout {
			t.Fatalf("%s: not within %s", what, timeout)
		}
		time.Sleep(time.Second)
	}
	d := time.Since(start)
	t.Logf("%s: after %s", what, d.Round(100*time.Millisecond))
	return d
}

// waitAgent waits for sshd and the agent API in a (re)started container.
func waitAgent(t *testing.T, v *vps) {
	t.Helper()
	eventually(t, 90*time.Second, v.container+": agent up", func() bool {
		out, _ := sh(t, "", "docker", "exec", v.container, "systemctl", "is-active", "ssh.service", "kvn-agent.service", "kvn-xray.service")
		return strings.Count(out, "active") == 3 && !strings.Contains(out, "inactive") && nodeHealth(t, v) != nil
	})
}

func TestIntegrationCluster(t *testing.T) {
	needDocker(t)
	agentDir := buildAgent(t)
	xrayClient := xrayClientBin(t)

	network := "kvn-it-net-" + randHex(4)
	mustSh(t, "", "docker", "network", "create", network)
	// Registered first, so it runs after the containers are removed.
	t.Cleanup(func() { sh(t, "", "docker", "network", "rm", network) })
	nodes := make([]*vps, 3)
	for i := range nodes {
		nodes[i] = startVPSOn(t, network)
	}
	cli, mustCLI := newCLI(t, t.TempDir())
	mustCLI("", "init", "--name", "it")
	names := []string{"vps1", "vps2", "vps3"}
	for i, v := range nodes {
		password := randHex(16)
		mustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		mustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		start := time.Now()
		mustCLI(password+"\n", append(v.addArgs(agentDir), "--name", names[i])...)
		t.Logf("%s provisioned in %s", names[i], time.Since(start).Round(time.Second))
	}
	wireCluster(t, nodes)

	// The nodes find each other: the later ones introduce themselves to
	// the earlier ones, which add their outbounds (one xray restart).
	eventually(t, 2*time.Minute, "every node in sync with both neighbours", func() bool {
		for _, v := range nodes {
			if !peerOK(nodeHealth(t, v), 2) {
				return false
			}
		}
		return true
	})
	if out := mustCLI("", "server", "status"); strings.Count(out, ": in sync, last round") != 6 {
		t.Fatalf("server status:\n%s", out)
	} else {
		t.Logf("server status:\n%s", indent(out))
	}

	// 1. A record written while node 3 is stopped.
	mustSh(t, "", "docker", "stop", nodes[2].container)
	_, errOut, code := cli("", "client", "add", "carol")
	if code != 0 || !strings.Contains(errOut, "delivered to 2 of 3 servers") ||
		!strings.Contains(errOut, "vps3: not reached; it gets the change from the other servers") {
		t.Fatalf("client add with a stopped server (code %d)", code)
	}
	mustSh(t, "", "docker", "start", nodes[2].container)
	waitAgent(t, nodes[2])
	wireCluster(t, nodes)
	if d := eventually(t, 40*time.Second, "record written while vps3 was stopped reaches it", func() bool {
		return nodeClient(t, nodes[2], "carol") == model.ClientActive
	}); d > 40*time.Second {
		t.Fatalf("took %s", d)
	}

	// 2. The admin reaches node 1 only: a pause reaches node 2 through
	// node 1 and cuts a download open through node 2.
	mustCLI("", "client", "add", "alice")
	var link *vless.Link
	for _, line := range strings.Split(strings.TrimSpace(mustCLI("", "device", "add", "alice", "--name", "laptop")), "\n") {
		if l, err := vless.Parse(strings.TrimSpace(line)); err == nil && l.Port == nodes[1].vlessPort {
			link = l
		}
	}
	if link == nil {
		t.Fatal("no static link for vps2")
	}
	socks, clientLog := startXrayClient(t, xrayClient, link)
	eventually(t, 60*time.Second, "alice through vps2", func() bool {
		_, err := proxiedGet(socks, "https://www.google.com/generate_204")
		return err == nil
	})
	blockSSH(t, nodes[1])
	blockSSH(t, nodes[2])
	slow := startSlowDownload(t, socks)
	_, errOut, code = cli("", "client", "pause", "alice")
	paused := time.Now()
	if code != 0 || !strings.Contains(errOut, "delivered to 1 of 3 servers") ||
		!strings.Contains(errOut, "vps2: not reached") || !strings.Contains(errOut, "vps3: not reached") {
		t.Fatalf("pause with only vps1 reachable (code %d)", code)
	}
	// The pause reaches vps2 from vps1 (at once, as vps1 got it from the
	// admin; a round at the latest). Meanwhile the download goes on
	// slowly (it would need minutes for its 50 MB).
	if eventually(t, 40*time.Second, "pause reaches vps2 through vps1", func() bool {
		return nodeClient(t, nodes[1], "alice") == model.ClientPaused
	}) > 40*time.Second {
		t.Fatal("too slow")
	}
	// From now on read at full speed (see TestIntegration): a cut stream
	// ends once the buffers along the path are drained.
	atPause := slow.got.Load()
	slow.fast.Store(true)
	select {
	case err := <-slow.done:
		if slow.got.Load() >= slowSize {
			t.Fatalf("download through vps2 completed despite the pause\n%s\n%s", agentLog(t, nodes[0]), agentLog(t, nodes[1]))
		}
		t.Logf("download through vps2 cut %s after the pause via vps1 (%d bytes before vps2 had it, %d drained after): %v",
			time.Since(paused).Round(100*time.Millisecond), atPause, slow.got.Load()-atPause, err)
	case <-time.After(30 * time.Second):
		t.Fatalf("download through vps2 still running 30s after vps2 got the pause\nclient log:\n%s\n%s", clientLog(), agentLog(t, nodes[1]))
	}
	waitAccess(t, socks, false, 30*time.Second, "alice through vps2 after the pause")
	if st := nodeClient(t, nodes[2], "alice"); st != model.ClientPaused {
		t.Fatalf("vps3 has alice %q", st)
	}

	// 3. Node 3 is cut off from the others; the admin still reaches node
	// 1 only.
	partition(t, nodes[2], nodes[:2])
	_, errOut, code = cli("", "client", "resume", "alice")
	if code != 0 || !strings.Contains(errOut, "delivered to 1 of 3 servers") {
		t.Fatalf("resume with only vps1 reachable (code %d)", code)
	}
	waitAccess(t, socks, true, 40*time.Second, "alice through vps2 after the resume via vps1")
	time.Sleep(40 * time.Second)
	if st := nodeClient(t, nodes[2], "alice"); st != model.ClientPaused {
		t.Fatalf("the resume crossed the partition: vps3 has alice %q", st)
	}
	if p := peerOf(nodeHealth(t, nodes[0]), "vps3"); p.Error == "" || p.InSync {
		t.Fatalf("vps1's status of the partitioned vps3: %+v", p)
	} else {
		t.Logf("vps1 about vps3 during the partition: %+v", p)
	}
	if p := peerOf(nodeHealth(t, nodes[2]), "vps1"); p.Error == "" {
		t.Fatalf("vps3's status of vps1 during the partition: %+v", p)
	}
	heal(t, nodes[2])
	healed := time.Now()
	eventually(t, 40*time.Second, "vps3 gets the resume after the partition", func() bool {
		return nodeClient(t, nodes[2], "alice") == model.ClientActive
	})
	t.Logf("partition healed; vps3 caught up in %s", time.Since(healed).Round(100*time.Millisecond))
	eventually(t, 60*time.Second, "every node in sync again", func() bool {
		for _, v := range nodes {
			if !peerOK(nodeHealth(t, v), 2) {
				return false
			}
		}
		return true
	})
	unblockSSH(t, nodes[1])
	unblockSSH(t, nodes[2])

	// Everything agrees with the admin's copy, and the admin sees the
	// sync in server status.
	out := mustCLI("", "server", "status")
	t.Logf("server status:\n%s", indent(out))
	if strings.Count(out, ": in sync, last round") != 6 {
		t.Fatal("server status does not show every pair in sync")
	}
	want := map[string]bool{}
	var sr agentapi.SyncResponse
	if err := agentCall(t, nodes[0], "POST", "/v1/sync", `{"digest":{}}`, &sr); err != nil {
		t.Fatal(err)
	}
	for _, r := range sr.Missing {
		want[stampKey(r)] = true
	}
	for _, v := range nodes[1:] {
		var other agentapi.SyncResponse
		if err := agentCall(t, v, "POST", "/v1/sync", `{"digest":{}}`, &other); err != nil {
			t.Fatal(err)
		}
		if len(other.Missing) != len(want) {
			t.Fatalf("%s holds %d records, vps1 %d", v.container, len(other.Missing), len(want))
		}
		for _, r := range other.Missing {
			if !want[stampKey(r)] {
				t.Fatalf("%s: %s differs from vps1", v.container, stampKey(r))
			}
		}
	}
	// The peer user's traffic is not accounted (no "kvn.peer" device).
	if out := mustCLI("", "usage", "--json"); strings.Contains(out, model.PeerUserID) {
		t.Fatalf("usage lists the peer user:\n%s", out)
	}
	for _, v := range nodes {
		out, _ := sh(t, "", "docker", "exec", v.container, "sh", "-c", "journalctl -u kvn-agent --no-pager | grep -i neighbour | tail -n 8")
		t.Logf("%s agent log (neighbours):\n%s", v.container, indent(out))
	}

	clusterQuota(t, nodes, cli, mustCLI, xrayClient)
}

// nodeUsage is the node's counter set (GET /v1/usage inside the
// container), as "node/device/period" -> up+down.
func nodeUsage(t *testing.T, v *vps) map[string]uint64 {
	t.Helper()
	var resp agentapi.UsageResponse
	if err := agentCall(t, v, "GET", "/v1/usage", "", &resp); err != nil {
		t.Logf("%s: %v", v.container, err)
		return nil
	}
	out := map[string]uint64{}
	for _, e := range resp.Entries {
		out[e.Node+"/"+e.Device+"/"+e.Period] = e.Up + e.Down
	}
	return out
}

// clusterQuota: step 4 of TestIntegrationCluster (node reports).
func clusterQuota(t *testing.T, nodes []*vps, cli func(string, ...string) (string, string, int), mustCLI func(string, ...string) string, xrayClient string) {
	const chunk = "https://speed.cloudflare.com/__down?bytes=6000000"
	mustCLI("", "client", "add", "dora", "--quota", "10MB")
	links := map[int]*vless.Link{}
	for _, line := range strings.Split(strings.TrimSpace(mustCLI("", "device", "add", "dora", "--name", "phone")), "\n") {
		if l, err := vless.Parse(strings.TrimSpace(line)); err == nil {
			links[l.Port] = l
		}
	}
	if links[nodes[0].vlessPort] == nil || links[nodes[1].vlessPort] == nil {
		t.Fatal("no static links for vps1 and vps2")
	}
	s1, log1 := startXrayClient(t, xrayClient, links[nodes[0].vlessPort])
	s2, log2 := startXrayClient(t, xrayClient, links[nodes[1].vlessPort])
	waitAccess(t, s1, true, 60*time.Second, "dora through vps1")
	waitAccess(t, s2, true, 60*time.Second, "dora through vps2")
	n1 := nodeHealth(t, nodes[0])
	if n1 == nil {
		t.Fatal("no health of vps1")
	}
	if n, err := proxiedGet(s1, chunk); err != nil {
		t.Fatalf("download through vps1 (%d bytes): %v\n%s", n, err, log1())
	}
	// vps2 gets vps1's counter of the phone from vps1's report (a poll and
	// a round at most).
	var dev string
	eventually(t, 30*time.Second, "vps1 counted the download", func() bool {
		for _, r := range usageRows(t, mustCLI) {
			if r.DeviceName == "phone" && r.Node == "vps1" && r.Up+r.Down >= 5_000_000 {
				dev = r.DeviceID
				return true
			}
		}
		return false
	})
	key := n1.NodeID + "/" + dev + "/" + model.Period(time.Now())
	eventually(t, 60*time.Second, "vps2 holds vps1's counter of the phone", func() bool {
		return nodeUsage(t, nodes[1])[key] >= 5_000_000
	})
	n, err := proxiedGet(s2, chunk)
	done := time.Now()
	t.Logf("download through vps2: %d bytes (%v)", n, err)
	d := eventually(t, 60*time.Second, "access of dora closed through both nodes", func() bool {
		_, e1 := proxiedGet(s1, "https://www.google.com/generate_204")
		_, e2 := proxiedGet(s2, "https://www.google.com/generate_204")
		return e1 != nil && e2 != nil
	})
	if took := time.Since(done); took > 40*time.Second {
		t.Fatalf("access closed %s after the traffic through vps2 (checked for %s)\n%s\n%s\n%s\n%s",
			took.Round(time.Second), d.Round(time.Second), log1(), log2(), agentLog(t, nodes[0]), agentLog(t, nodes[1]))
	}
	t.Logf("quota of dora closed on both nodes %s after the traffic through vps2", time.Since(done).Round(100*time.Millisecond))

	// Every node holds the same counters; then "kvn usage" from either node
	// alone is the same and shows both nodes' rows.
	eventually(t, 60*time.Second, "vps1 and vps2 hold the same counters", func() bool {
		a, b := nodeUsage(t, nodes[0]), nodeUsage(t, nodes[1])
		if len(a) == 0 || len(a) != len(b) {
			return false
		}
		for k, v := range a {
			if b[k] != v {
				return false
			}
		}
		return true
	})
	usageVia := func(only int) string {
		for i, v := range nodes {
			if i != only {
				blockSSH(t, v)
			}
		}
		defer func() {
			for i, v := range nodes {
				if i != only {
					unblockSSH(t, v)
				}
			}
		}()
		return mustCLI("", "usage", "--json")
	}
	u1, u2 := usageVia(0), usageVia(1)
	if u1 != u2 {
		t.Fatalf("usage from vps1 alone:\n%s\nfrom vps2 alone:\n%s", u1, u2)
	}
	var rows []usageRow
	if err := json.Unmarshal([]byte(u1), &rows); err != nil {
		t.Fatal(err)
	}
	var total uint64
	perNode := map[string]bool{}
	for _, r := range rows {
		if r.DeviceID == dev {
			total += r.Up + r.Down
			perNode[r.Node] = true
		}
	}
	if !perNode["vps1"] || !perNode["vps2"] || total < 10_000_000 {
		t.Fatalf("usage of the phone from one node: %d bytes on %v\n%s", total, perNode, u1)
	}
	t.Logf("usage of the phone, the same from either node alone: %d bytes on %v", total, perNode)

	// The admin cannot reach vps1: its status comes from its report.
	blockSSH(t, nodes[0])
	out, _, code := cli("", "server", "status")
	unblockSSH(t, nodes[0])
	t.Logf("server status with vps1 unreachable (code %d):\n%s", code, indent(out))
	if code == 0 || !strings.Contains(out, "vps1: unreachable") || !strings.Contains(out, "as of its report via vps") ||
		!strings.Contains(out, "(node "+n1.NodeID+"):\n  agent ") {
		t.Fatal("server status does not show vps1 from a neighbour's report")
	}
}

func usageRows(t *testing.T, mustCLI func(string, ...string) string) []usageRow {
	t.Helper()
	var rows []usageRow
	out := mustCLI("", "usage", "--json")
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("usage json: %v\n%s", err, out)
	}
	return rows
}

// agentLog is the tail of a node's agent journal (for failures).
func agentLog(t *testing.T, v *vps) string {
	t.Helper()
	out, _ := sh(t, "", "docker", "exec", v.container, "sh", "-c", "journalctl -u kvn-agent --no-pager | tail -n 25")
	return v.container + " agent log:\n" + indent(out)
}

func stampKey(r state.Record) string {
	return fmt.Sprintf("%s/%s@%d.%d/%x", r.Kind, r.ID, r.Version.Wall, r.Version.Counter, r.Sig[:8])
}
