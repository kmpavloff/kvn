//go:build integration

// End-to-end test of the app with two nodes of one cluster (docs/M3.md,
// 5.2-5.5, 3.6 and 10). The nodes exchange records and enrollment
// observations inside VLESS. The app enrolls through the node that is not
// the first by ID (the first one does not take clients then, so the
// multi-node invite is tried in order); the other node learns the
// enrollment at once and serves the app too; its requests go to the node
// they travel through, so a pause is seen as a pause through either.
// "device invite" works while the admin reaches one node only; with the
// enrollment node stopped the other one serves profile and status, the
// device is reset and the new installation enrolls through the other
// node, and the old installation hears "reset" from both.
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationInviteTwoNodes -v -timeout 30m ./client
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/core/profile"
	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
)

// itBlockVLESS makes the node's VLESS port refuse connections (true) or
// accept them again, as for a node that is down for clients.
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

// itSleepGuard reports, when the test fails, that this machine slept
// while it ran: the Docker VM's clock lags after a sleep, so the nodes
// refuse the app's signed requests as stale ("request time is off") and
// open connections break; such a failure says nothing about the code.
// Go's monotonic clock does not advance during a macOS sleep, the wall
// clock does.
func itSleepGuard(t *testing.T) {
	start := time.Now()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		now := time.Now()
		if slept := now.Round(0).Sub(start.Round(0)) - now.Sub(start); slept > 30*time.Second {
			t.Logf("NOTE: this machine slept for about %s during the test (wall clock ran ahead of the monotonic clock); "+
				"the Docker VM's clock lags after a sleep, so this failure is most likely not the code's", slept.Round(time.Second))
		}
	})
}

// itNodeIP is the container's address on its Docker network.
func itNodeIP(t *testing.T, v *itVPS) string {
	t.Helper()
	ip := strings.TrimSpace(itMustSh(t, "", "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", v.container))
	if ip == "" {
		t.Fatalf("%s has no address", v.container)
	}
	return ip
}

// itWire makes 127.0.0.1:<VLESS port of node j> inside node i lead to
// node j on the Docker network (the nodes' records name 127.0.0.1 and the
// published port, as for the admin and the app on this machine; see
// docs/M3.md, 10). Run again after a container restart.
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

// itBlockSSH makes the admin unable to reach a node (true) or lifts it.
func itBlockSSH(t *testing.T, v *itVPS, block bool) {
	t.Helper()
	itSh("", "docker", "exec", v.container, "nft", "delete", "table", "inet", "kvnit_ssh")
	if block {
		itMustSh(t, "table inet kvnit_ssh {\n\tchain in {\n\t\ttype filter hook input priority -20; policy accept;\n\t\ttcp dport 22 reject with tcp reset\n\t}\n}\n",
			"docker", "exec", "-i", v.container, "nft", "-f", "-")
	}
}

// itAgentGet reads the agent's admin API inside the container (bash's
// /dev/tcp: the image has no curl), not through the admin.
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

// itInSync: the node's last round with each of its n neighbours succeeded
// in sync.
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

// itEnrolledAt is the enrollment of a device as the node computes it.
func itEnrolledAt(v *itVPS, device string) *time.Time {
	var st agentapi.StatusResponse
	if itAgentGet(v, "/v1/status", &st) != nil {
		return nil
	}
	return st.Devices[device].EnrolledAt
}

func itEventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > timeout {
			t.Fatalf("%s: not within %s", what, timeout)
		}
		time.Sleep(time.Second)
	}
	t.Logf("%s: after %s", what, time.Since(start).Round(100*time.Millisecond))
}

// itProfileWith is the engine profile with the server of node first.
func itProfileWith(t *testing.T, profileJSON, node string) string {
	t.Helper()
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range p.Servers {
		if s.ID == "vless:"+node {
			p.Servers[0], p.Servers[i] = p.Servers[i], p.Servers[0]
			b, _ := p.JSON()
			return string(b)
		}
	}
	t.Fatalf("node %s not in the profile", node)
	return ""
}

func TestIntegrationInviteTwoNodes(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	cliBin, agentDir := itBuild(t)
	network := "kvn-it-net-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", network)
	// Registered first, so it runs after the containers are removed.
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network)}
	// On failure, the agents' journals (registered after the containers,
	// so it runs before they are removed).
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "-u", "kvn-xray", "--no-pager", "-o", "short-precise")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})
	home := t.TempDir()
	run := func(stdin string, args ...string) (string, string, error) {
		t.Helper()
		cmd := exec.Command(cliBin, append([]string{"--home", home}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		t.Logf("kvn %s -> %v\n%s", strings.Join(args, " "), err, errb.String())
		return out.String(), errb.String(), err
	}
	kvn := func(stdin string, args ...string) string {
		t.Helper()
		out, _, err := run(stdin, args...)
		if err != nil {
			t.Fatalf("kvn %s failed", strings.Join(args, " "))
		}
		return out
	}
	kvn("", "init", "--name", "two-it")
	for i, v := range vps {
		password := itRandHex(16)
		itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		start := time.Now()
		kvn(password+"\n", "server", "add", "--host", "127.0.0.1", "--port", strconv.Itoa(v.sshPort), "--name", fmt.Sprintf("vps%d", i+1),
			"--vless-port", strconv.Itoa(v.vlessPort), "--agent-dir", agentDir, "--password-stdin", "--skip-upgrade")
		t.Logf("provisioning vps%d took %s", i+1, time.Since(start).Round(time.Second))
	}
	itWire(t, vps)
	itEventually(t, 2*time.Minute, "both nodes in sync with each other", func() bool { return itInSync(vps[0], 1) && itInSync(vps[1], 1) })
	kvn("", "client", "add", "alice")
	link := strings.TrimSpace(kvn("", "device", "add", "alice", "--name", "phone", "--invite"))
	inv, err := profile.ParseInviteLink(link)
	if err != nil || len(inv.Nodes) != 2 {
		t.Fatalf("invite link: %v, %d nodes", err, len(inv.Nodes))
	}
	// The invite lists the nodes by ID: first is the first by ID.
	var first, second *itVPS
	for _, v := range vps {
		if v.vlessPort == inv.Nodes[0].Port {
			first = v
		} else {
			second = v
		}
	}
	if first == nil || second == nil {
		t.Fatal("invite nodes do not match the containers")
	}

	// 1. Enrollment while the first node does not take clients: it goes to
	// the second.
	itBlockVLESS(t, first, true)
	c, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := c.AcceptInvite(link)
	if err != nil {
		t.Fatalf("accept invite with the first node down: %v", err)
	}
	t.Logf("enrolled in %s", time.Since(start).Round(time.Millisecond))
	itBlockVLESS(t, first, false)
	st := itState(t, out)
	if st.Status.State != clientapi.StateActive || len(st.Nodes) != 2 {
		t.Fatalf("state after enrollment: %s", out)
	}
	firstID, secondID := st.Nodes[0].ID, st.Nodes[1].ID // by ID
	if s := stateOf(t, c); s.NodeID != secondID || s.LastNode != secondID {
		t.Fatalf("enrolled through %s, last node %s; want %s", s.NodeID, s.LastNode, secondID)
	}

	// 2. The first node learns the enrollment at once (the observation
	// goes out with a round right after the enrollment) and serves the
	// app: a refresh asking it first gets its profile.
	itEventually(t, 15*time.Second, "the first node knows the enrollment", func() bool { return itEnrolledAt(first, inv.DeviceID) != nil })
	if a, b := itEnrolledAt(first, inv.DeviceID), itEnrolledAt(second, inv.DeviceID); a == nil || b == nil || !a.Equal(*b) {
		t.Fatalf("enrolled_at differs: %v %v", a, b)
	}
	setLastNode(t, c, firstID)
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the first node: %v %s", err, out)
	}
	if s := stateOf(t, c); s.NodeID != firstID {
		t.Fatalf("profile served by %s, want the first node", s.NodeID)
	}
	ep, err := c.EngineProfile()
	if err != nil {
		t.Fatal(err)
	}
	eng, proxy := startProxy(t, itProfileWith(t, ep, secondID))
	waitAccess(t, proxy, true, "engine on the enrollment node")
	if out, err = c.RefreshThrough(eng); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the running tunnel: %v %s", err, out)
	}
	// An engine on the other node: the probe through it gets a profile.
	engOther, proxyOther := startProxy(t, itProfileWith(t, ep, firstID))
	waitAccess(t, proxyOther, true, "engine on the other node")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	out, err = c.CheckThrough(ctx, engOther, 10*time.Second)
	cancel()
	if err != nil || itState(t, out).Status.State != clientapi.StateActive || stateOf(t, c).NodeID != firstID {
		t.Fatalf("probe through the other node: %v %s", err, out)
	}
	engOther.Stop()

	// 3. Paused on the cluster: seen as paused, through either node.
	kvn("", "client", "pause", "alice")
	waitAccess(t, proxy, false, "after pause")
	for _, n := range []string{firstID, secondID} {
		setLastNode(t, c, n)
		if out, err = c.Refresh(); err != nil {
			t.Fatalf("refresh while paused: %v", err)
		}
		if st = itState(t, out); st.Status.State != clientapi.StatePaused || st.Status.Reason != clientapi.ReasonClientPaused {
			t.Fatalf("state while paused: %s", out)
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	out, err = c.CheckThrough(ctx, eng, 10*time.Second)
	cancel()
	if err != nil || itState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("probe while paused: %v %s", err, out)
	}
	kvn("", "client", "resume", "alice")
	waitAccess(t, proxy, true, "after resume")
	eng.Stop()

	// 4. "device invite" while the admin reaches the first node only: the
	// enrollment through the second is known through the first (it
	// refuses to replace the enrolled app without --reset), and a device
	// that has not enrolled gets its new link.
	kvn("", "device", "add", "alice", "--name", "tablet", "--invite")
	itBlockSSH(t, second, true)
	if _, errOut, err := run("", "device", "invite", "phone"); err == nil || !strings.Contains(errOut, "enrolled on") {
		t.Fatalf("invite of the enrolled phone with the enrollment node unreachable: %v", err)
	}
	if _, errOut, err := run("", "device", "invite", "tablet"); err != nil || !strings.Contains(errOut, "not reachable; its enrollments are known from") {
		t.Fatalf("invite with one node reachable: %v", err)
	}
	itBlockSSH(t, second, false)

	// 5. The enrollment node stops: the other serves profile and status.
	itMustSh(t, "", "docker", "stop", second.container)
	setLastNode(t, c, secondID)
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive || stateOf(t, c).NodeID != firstID {
		t.Fatalf("refresh with the enrollment node stopped: %v %s", err, out)
	}
	_, errOut, err := run("", "client", "pause", "alice")
	if err != nil || !strings.Contains(errOut, "delivered to 1 of 2 servers") {
		t.Fatalf("pause with the enrollment node stopped: %v", err)
	}
	ep, _ = c.EngineProfile()
	_, proxyFirst := startProxy(t, itProfileWith(t, ep, firstID))
	waitAccess(t, proxyFirst, false, "after the pause through the first node")
	// The device tunnel no longer works: the status through the
	// enrollment user of the first node says why.
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("status with the enrollment node stopped: %v %s", err, out)
	}
	kvn("", "client", "resume", "alice")

	// 6. Reset with the enrollment node still stopped (known through the
	// first: it exchanged with it a moment ago); the new installation
	// enrolls through the first node; the old one hears "reset".
	resetLink := strings.TrimSpace(kvn("", "device", "invite", "phone", "--reset"))
	c2, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if out, err = c2.AcceptInvite(resetLink); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("new installation through the first node: %v %s", err, out)
	}
	if s := stateOf(t, c2); s.NodeID != firstID {
		t.Fatalf("new installation enrolled through %s", s.NodeID)
	}
	if out, err = c.Refresh(); err != nil || itState(t, out).Status != (clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}) {
		t.Fatalf("old installation after the reset: %v %s", err, out)
	}
	// The enrollment node comes back: it gets the reset and the new
	// enrollment from the first; the old installation hears "reset" from
	// it too, the new one works through it.
	itMustSh(t, "", "docker", "start", second.container)
	itEventually(t, 90*time.Second, "the enrollment node is back", func() bool {
		out, _ := itSh("", "docker", "exec", second.container, "systemctl", "is-active", "ssh.service", "kvn-agent.service", "kvn-xray.service")
		return strings.Count(out, "active") == 3 && !strings.Contains(out, "inactive")
	})
	itWire(t, vps)
	itEventually(t, 90*time.Second, "the nodes in sync again", func() bool { return itInSync(first, 1) && itInSync(second, 1) })
	if a, b := itEnrolledAt(first, inv.DeviceID), itEnrolledAt(second, inv.DeviceID); a == nil || b == nil || !a.Equal(*b) {
		t.Fatalf("enrolled_at after the reset: %v %v", a, b)
	}
	setLastNode(t, c, secondID)
	if out, err = c.Refresh(); err != nil || itState(t, out).Status != (clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}) {
		t.Fatalf("old installation through the restarted node: %v %s", err, out)
	}
	setLastNode(t, c2, secondID)
	if out, err = c2.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive || stateOf(t, c2).NodeID != secondID {
		t.Fatalf("new installation through the restarted node: %v %s", err, out)
	}
}
