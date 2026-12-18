//go:build integration

// End-to-end test of the admin API inside VLESS (docs/M3.md, 7.7, step
// M3.6) through the admin core's Call, against three Docker "VPS" nodes of
// one cluster:
//
//  1. vps3 runs the agent of M3.5 (built from git, with its unit file),
//     which has no admin API inside VLESS: every command reaches vps1 and
//     vps2 inside VLESS and vps3 over SSH, and the log says so;
//  2. SSH to vps1 and vps2 is blocked: client, device, invite, usage,
//     status and server-set operations still work, the records reach both
//     nodes; vps3 keeps going over SSH;
//  3. SSH to vps3 is blocked too: vps3 is not reached, the change gets to
//     it from the others;
//  4. vps2 is removed with SSH still blocked: the tombstone goes inside
//     VLESS, uninstalling kvn (root on the host) is left as a warning;
//     vps2 stops serving and its admin listener refuses a request signed
//     by the admin key (node_removed).
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationCoreAdminVLESS -v -timeout 40m ./kvncore
//
// Env: KVN_IT_OLD_AGENT_REF  git revision of the older agent (default: the
// M3.5 commit).
package kvncore

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/state"
)

// itOldAgentRef is the commit of step M3.5: its agent has no admin API
// inside VLESS.
const itOldAgentRef = "4ae9162"

// itBuildOldAgent builds the agent of an earlier revision of this
// repository (git archive, so the working tree is not touched) for the
// Docker host into dir.
func itBuildOldAgent(t *testing.T, dir string) {
	t.Helper()
	ref := os.Getenv("KVN_IT_OLD_AGENT_REF")
	if ref == "" {
		ref = itOldAgentRef
	}
	itBuildAgentAt(t, dir, ref)
}

// itBuildAgentAt builds the agent of revision ref into dir.
func itBuildAgentAt(t *testing.T, dir, ref string) {
	t.Helper()
	src := t.TempDir()
	archive := exec.Command("sh", "-c", `git archive --format=tar "$1" | tar -x -C "$2"`, "sh", ref, src)
	archive.Dir = repoRoot
	if out, err := archive.CombinedOutput(); err != nil {
		t.Fatalf("git archive %s (set KVN_IT_OLD_AGENT_REF or KVN_IT_PRE_ROUTING_REF to a revision this clone has): %v\n%s", ref, err, out)
	}
	arch := strings.TrimSpace(itMustSh(t, "", "docker", "info", "--format", "{{.Architecture}}"))
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	cmd := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(dir, "kvn-agent"), "./cmd/kvn-agent")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent %s: %v\n%s", ref, err, out)
	}
	t.Logf("built the agent of %s", ref)
}

// itBlockSSH drops connections to the node's SSH port (true) or lets them
// through again.
func itBlockSSH(t *testing.T, v *itVPS, block bool) {
	t.Helper()
	itSh("", "docker", "exec", v.container, "nft", "delete", "table", "inet", "kvnit_ssh")
	if !block {
		return
	}
	itMustSh(t, `table inet kvnit_ssh {
	chain in {
		type filter hook input priority -10;
		tcp dport 22 drop
	}
}
`, "docker", "exec", "-i", v.container, "nft", "-f", "-")
}

// itAdminVLESS sends a GET signed with the admin key straight to the admin
// listener inside VLESS on the node (127.0.0.1:7075 in the container) and
// returns the raw answer.
func itAdminVLESS(t *testing.T, a *testCore, v *itVPS, nodeID, path string) string {
	t.Helper()
	priv, err := a.admin().Home.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := a.admin().Home.Replica()
	if err != nil {
		t.Fatal(err)
	}
	me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
	auth := agentapi.NewAdminAuth(agentapi.AdminMethod(http.MethodGet, path), rep.ClusterID(), me, nodeID, time.Now())
	auth.Sign(priv, nil)
	script := fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/7075 && printf 'GET %%s HTTP/1.0\r\n%s: %%s\r\n\r\n' %q %q >&3 && cat <&3`,
		agentapi.HeaderAdminAuth, path, auth.Encode())
	out, err := itSh("", "docker", "exec", v.container, "bash", "-c", script)
	if err != nil {
		t.Fatalf("admin listener on %s: %v: %s", v.container, err, out)
	}
	return out
}

func TestIntegrationCoreAdminVLESS(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	agentDir, xrayDir := itAgents(t)
	oldDir := t.TempDir()
	itBuildOldAgent(t, oldDir)
	network := "kvn-it-net-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network), itStartVPSOn(t, network)}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager", "-o", "short-precise", "-n", "100")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})
	names := []string{"vps1", "vps2", "vps3"}

	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: t.TempDir() + "/admin", AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "vless-it"}, nil)
	for i, v := range vps {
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
	itWire(t, vps)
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

	// vps3 gets the agent of M3.5 and its unit file (without the listener
	// flag that agent does not know).
	old := vps[2]
	itMustSh(t, "", "docker", "cp", filepath.Join(oldDir, "kvn-agent"), old.container+":/usr/local/lib/kvn/kvn-agent.old")
	itMustSh(t, "", "docker", "exec", old.container, "sh", "-c",
		"mv /usr/local/lib/kvn/kvn-agent.old /usr/local/lib/kvn/kvn-agent && "+
			"sed -i 's/ --admin-vless-api [^ ]*//' /etc/systemd/system/kvn-agent.service && "+
			"systemctl daemon-reload && systemctl restart kvn-agent")
	itEventually(t, 2*time.Minute, "three nodes in sync, vps3 on the old agent", func() bool {
		h := itHealth(old)
		return h != nil && !h.Info.Has(agentapi.FeatureAdminVLESS) && h.Info.Has(agentapi.FeatureNodeRemoval) &&
			itInSync(vps[0], 2) && itInSync(vps[1], 2) && itInSync(old, 2)
	})

	// mustLog calls a method that must succeed and returns its log.
	mustLog := func(method string, req any, out any) string {
		t.Helper()
		env, resp := a.call(method, req)
		if env.Error != nil {
			t.Fatalf("%s: %s", method, resp)
		}
		if out != nil {
			if err := json.Unmarshal(env.Result, out); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
		}
		text := strings.Join(env.Log, "\n")
		t.Logf("%s:\n%s", method, indentLines(text))
		return text
	}
	contains := func(what, text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Fatalf("%s: log lacks %q:\n%s", what, w, text)
			}
		}
	}
	const viaVLESS = "connected: vps1 inside VLESS, vps2 inside VLESS, vps3 over SSH (inside VLESS: "

	// 1. Everything reachable: vps1 and vps2 inside VLESS, vps3 over SSH.
	log := mustLog("client.add", map[string]any{"name": "alice"}, nil)
	contains("client.add", log, viaVLESS, "delivered to 3 of 3 servers")

	// 2. No SSH to vps1 and vps2.
	itBlockSSH(t, vps[0], true)
	itBlockSSH(t, vps[1], true)
	var bob struct {
		ID string `json:"id"`
	}
	contains("client.add", mustLog("client.add", map[string]any{"name": "bob", "max_devices": 3}, &bob), viaVLESS, "delivered to 3 of 3 servers")
	var clients struct {
		Clients []struct{ Name string } `json:"clients"`
	}
	contains("client.list", mustLog("client.list", nil, &clients), viaVLESS)
	if len(clients.Clients) != 2 {
		t.Fatalf("client.list: %+v", clients)
	}
	var dev struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	contains("device.add", mustLog("device.add", map[string]any{"client": "bob", "name": "phone", "invite": true}, &dev),
		viaVLESS, "delivered to 3 of 3 servers")
	var inv struct {
		Link string `json:"link"`
	}
	contains("device.invite", mustLog("device.invite", map[string]any{"device": dev.DeviceID}, &inv), viaVLESS, "delivered to 3 of 3 servers")
	if inv.Link == "" || inv.Link == dev.Invite.Link {
		t.Fatalf("device.invite: %+v", inv)
	}
	contains("client.pause", mustLog("client.pause", map[string]any{"client": "bob"}, nil), viaVLESS, "delivered to 3 of 3 servers")
	for _, v := range vps {
		var st agentapi.StatusResponse
		if err := itAgentGet(v, "/v1/status", &st); err != nil {
			t.Fatal(err)
		}
		if d, ok := st.Devices[dev.DeviceID]; !ok || d.Allowed || !strings.Contains(d.Reason, "paused") {
			t.Fatalf("%s: device after the pause: %+v", v.container, st.Devices)
		}
	}
	contains("usage.list", mustLog("usage.list", nil, nil), viaVLESS)
	var status struct {
		Servers []struct {
			Name    string `json:"name"`
			Problem string `json:"problem"`
			Path    string `json:"path"`
			Managed bool   `json:"managed"`
			Health  *struct {
				Features []string `json:"features"`
			} `json:"health"`
		} `json:"servers"`
	}
	mustLog("server.status", nil, &status)
	paths := map[string]string{}
	for _, s := range status.Servers {
		if s.Problem != "" || s.Health == nil {
			t.Fatalf("server.status: %+v", status)
		}
		paths[s.Name] = s.Path
	}
	if paths["vps1"] != "vless" || paths["vps2"] != "vless" || paths["vps3"] != "ssh" {
		t.Fatalf("server.status paths: %v", paths)
	}
	var set struct{ Status string }
	contains("server.set", mustLog("server.set", map[string]any{"name": "vps2", "status": "excluded"}, &set), viaVLESS, "delivered to 3 of 3 servers")
	contains("server.set", mustLog("server.set", map[string]any{"name": "vps2", "status": "active"}, &set), viaVLESS, "delivered to 3 of 3 servers")

	// 3. No SSH to vps3 either: not reached; it gets the change from the
	// others.
	itBlockSSH(t, old, true)
	var dev2 struct {
		DeviceID string `json:"device_id"`
	}
	log = mustLog("device.add", map[string]any{"client": "alice", "name": "laptop"}, &dev2)
	contains("device.add", log, "connected: vps1 inside VLESS, vps2 inside VLESS", "delivered to 2 of 3 servers",
		"vps3: not reached; it gets the change from the other servers")
	itEventually(t, 90*time.Second, "vps3 gets the device from its neighbours", func() bool {
		var st agentapi.StatusResponse
		if itAgentGet(old, "/v1/status", &st) != nil {
			return false
		}
		_, ok := st.Devices[dev2.DeviceID]
		return ok
	})
	itBlockSSH(t, old, false)

	// 4. vps2 removed with its SSH still blocked.
	var rm struct {
		Uninstalled bool     `json:"uninstalled"`
		Warnings    []string `json:"warnings"`
	}
	log = mustLog("server.remove", map[string]any{"name": "vps2"}, &rm)
	contains("server.remove", log, "vps2 inside VLESS")
	if rm.Uninstalled || len(rm.Warnings) != 1 || !strings.Contains(rm.Warnings[0], "cannot log in over SSH") {
		t.Fatalf("server.remove: %+v", rm)
	}
	itEventually(t, 60*time.Second, "vps2 stops serving", func() bool {
		h := itHealth(vps[1])
		return h != nil && h.XrayUsers == 0
	})
	got := itAdminVLESS(t, a, vps[1], nodeID["vps2"], "/v1/info")
	if !strings.Contains(got, " 403 ") || !strings.Contains(got, agentapi.CodeNodeRemoved) {
		t.Fatalf("the removed node's admin listener answered a signed request: %s", got)
	}
	t.Logf("removed node: %s", strings.SplitN(got, "\r\n", 2)[0])
	mustLog("server.status", nil, &status)
	var left []string
	for _, s := range status.Servers {
		left = append(left, s.Name)
	}
	if !slices.Equal(left, []string{"vps1", "vps3"}) {
		t.Fatalf("server.status after the removal: %v", left)
	}
}

func indentLines(s string) string {
	if s == "" {
		return "  (no log)"
	}
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}
