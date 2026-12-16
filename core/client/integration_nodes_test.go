//go:build integration

// End-to-end test of the app with two nodes of one cluster (docs/M3.md,
// 5.5 and 7.5: M2 agents, which do not replicate enrollments). The app
// enrolls through the node that is not the first by ID (the first one is
// unreachable then, so the multi-node invite is tried in order); its
// requests then go to the node they travel through, so the profile
// refresh works, a pause is seen as a pause, and a node that does not
// know the enrollment only sends the request on.
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationInviteTwoNodes -v -timeout 30m ./client
package client

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/core/profile"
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
	vps := []*itVPS{itStartVPS(t), itStartVPS(t)}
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
	kvn := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(cliBin, append([]string{"--home", home}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		t.Logf("kvn %s -> %v\n%s", strings.Join(args, " "), err, errb.String())
		if err != nil {
			t.Fatalf("kvn %s failed", strings.Join(args, " "))
		}
		return out.String()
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

	// Enrollment while the first node does not take clients: it goes to
	// the second; the first one does not know it (M2 agents).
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

	// The profile refresh goes to the node of the enrollment (M2 sent it
	// to the first by ID, which refused).
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh: %v %s", err, out)
	}
	// The engine starts with that node; traffic and the refresh through
	// the running tunnel work.
	ep, err := c.EngineProfile()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := profile.Parse([]byte(ep))
	if p.Servers[0].ID != "vless:"+secondID {
		t.Fatalf("engine profile starts with %s", p.Servers[0].ID)
	}
	eng, proxy := startProxy(t, ep)
	waitAccess(t, proxy, true, "engine on the enrollment node")
	if eng.Server() != "vless:"+secondID {
		t.Fatalf("engine server %s", eng.Server())
	}
	if out, err = c.RefreshThrough(eng); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the running tunnel: %v %s", err, out)
	}

	// An engine on the other node: traffic works (the device credential is
	// on every node), the node does not know the enrollment. The probe
	// sees "the node answered"; a refresh gets the profile from the other
	// node through a temporary tunnel.
	engOther, proxyOther := startProxy(t, itProfileWith(t, ep, firstID))
	waitAccess(t, proxyOther, true, "engine on the other node")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, err = c.CheckThrough(ctx, engOther, 10*time.Second)
	cancel()
	if !NodeAnswered(err) {
		t.Fatalf("probe through the node without the enrollment: %v", err)
	}
	t.Logf("probe through the other node: %v", err)
	if out, err = c.RefreshThrough(engOther); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the other node: %v %s", err, out)
	}
	engOther.Stop()

	// Paused on the cluster, with the node that does not know the device
	// asked first: it refuses, the other says why.
	setLastNode(t, c, firstID)
	kvn("", "client", "pause", "alice")
	waitAccess(t, proxy, false, "after pause")
	out, err = c.Refresh()
	if err != nil {
		t.Fatalf("refresh while paused: %v", err)
	}
	if st = itState(t, out); st.Status.State != clientapi.StatePaused || st.Status.Reason != clientapi.ReasonClientPaused {
		t.Fatalf("state while paused: %s", out)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	out, err = c.CheckThrough(ctx, eng, 10*time.Second)
	cancel()
	if err != nil || itState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("probe while paused: %v %s", err, out)
	}
	kvn("", "client", "resume", "alice")
	waitAccess(t, proxy, true, "after resume")
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive || stateOf(t, c).LastNode != secondID {
		t.Fatalf("refresh after resume: %v %s", err, out)
	}

	// The enrollment node stops: with M2 agents the other node cannot
	// serve the device (docs/M3.md 7.5); it lets it through and refuses,
	// which the app sees as "the node answered", not as no connection.
	itMustSh(t, "", "docker", "stop", second.container)
	out, err = c.Refresh()
	if !NodeAnswered(err) {
		t.Fatalf("refresh with the enrollment node stopped: %v %s", err, out)
	}
	t.Logf("with the enrollment node stopped: %v", err)
}
