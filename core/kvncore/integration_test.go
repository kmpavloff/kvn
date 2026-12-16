//go:build integration

// End-to-end test of the app core (docs/M2.md, M2.3), through Call only:
// an admin core creates a cluster, provisions a systemd Debian container
// ("VPS") over SSH with the real provisioner (step events observed), adds
// a client and a device with an invite; a second core in its own directory
// with its own storage key (the client app) accepts the invite, starts the
// engine in proxy mode and carries real traffic; the admin sees the usage;
// after a pause the traffic stops and the client app's profile says
// "paused".
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationCore -v -timeout 30m ./kvncore
//
// Needs Docker and Internet (the Reality camouflage site and the traffic
// target). Fast mode as in cmd/kvn: the VPS image has the provisioner's
// packages pre-installed; the node's xray archive comes from the
// directory $KVN_XRAY_CACHE, passed to the core as xray_dir (the app's
// bundled archives); else it is downloaded once into the user cache dir.
// GitHub resolves to 127.0.0.1 in the container.
//
// Env: KVN_IT_BASE  base image (default debian:12)
//
//	KVN_IT_KEEP=1  keep the container and image
package kvncore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/internal/provision"
	"kvn/internal/version"
	"kvn/internal/xraydist"
)

var repoRoot = func() string { p, _ := filepath.Abs("../.."); return p }()

var itGithubHosts = []string{"github.com", "api.github.com", "codeload.github.com",
	"objects.githubusercontent.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"}

func itSh(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func itMustSh(t *testing.T, stdin, name string, args ...string) string {
	t.Helper()
	out, err := itSh(stdin, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func itFreePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func itRandHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// itAgents builds the agent for the Docker host into a directory (the
// app's agent_dir) and returns it with the node's xray directory.
func itAgents(t *testing.T) (agentDir, xrayDir string) {
	arch := strings.TrimSpace(itMustSh(t, "", "docker", "info", "--format", "{{.Architecture}}"))
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	if goarch == "" {
		t.Fatalf("unsupported docker arch %q", arch)
	}
	agentDir = t.TempDir()
	cmd := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(agentDir, "kvn-agent-linux-"+goarch), "./cmd/kvn-agent")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v\n%s", err, out)
	}
	xrayDir = os.Getenv(xraydist.EnvOverride)
	if xrayDir == "" {
		base, _ := os.UserCacheDir()
		src := &xraydist.Source{Cache: filepath.Join(base, "kvn", "it-xray", version.Xray)}
		if _, err := src.NodeBinary(context.Background(), goarch, func(m string) { t.Log(m) }); err != nil {
			t.Fatal(err)
		}
		xrayDir = src.Cache
	}
	return agentDir, xrayDir
}

type itVPS struct {
	container          string
	sshPort, vlessPort int
}

func itStartVPS(t *testing.T) *itVPS { t.Helper(); return itStartVPSOn(t, "") }

// itStartVPSOn starts a VPS container, on the given Docker network if set.
func itStartVPSOn(t *testing.T, network string) *itVPS {
	t.Helper()
	id := itRandHex(4)
	image, container := "kvn-it-vps:"+id, "kvn-it-"+id
	keep := os.Getenv("KVN_IT_KEEP") == "1"
	base := os.Getenv("KVN_IT_BASE")
	if base == "" {
		base = "debian:12"
	}
	start := time.Now()
	itMustSh(t, "", "docker", "build", "-q", "--build-arg", "BASE="+base,
		"--build-arg", "PACKAGES="+strings.Join(provision.Packages, " "), "-t", image, filepath.Join(repoRoot, "test/vps"))
	t.Logf("VPS image built in %s", time.Since(start).Round(time.Second))
	if !keep {
		t.Cleanup(func() { itSh("", "docker", "rmi", "-f", image) })
	}
	v := &itVPS{container: container, sshPort: itFreePort(t), vlessPort: itFreePort(t)}
	args := []string{"run", "-d", "--name", container, "--hostname", "kvn-vps",
		"--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
		"-p", fmt.Sprintf("127.0.0.1:%d:22", v.sshPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", v.vlessPort, v.vlessPort)}
	if network != "" {
		args = append(args, "--network", network)
	}
	for _, h := range itGithubHosts {
		args = append(args, "--add-host", h+":127.0.0.1")
	}
	itMustSh(t, "", "docker", append(args, image)...)
	if !keep {
		t.Cleanup(func() { itSh("", "docker", "rm", "-f", container) })
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		out, _ := itSh("", "docker", "exec", container, "systemctl", "is-active", "ssh.service")
		if strings.TrimSpace(out) == "active" {
			return v
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshd did not start: %s", out)
		}
		time.Sleep(time.Second)
	}
}

func itGet(proxy *url.URL, target string, timeout time.Duration) (int64, error) {
	c := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	resp, err := c.Get(target)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if resp.StatusCode/100 != 2 {
		return n, fmt.Errorf("status %s", resp.Status)
	}
	return n, err
}

// itWaitAccess polls until a new connection through the proxy works (or,
// with want false, fails): access changes when the agent applies a
// record, a few seconds after the call returns.
func itWaitAccess(t *testing.T, proxy *url.URL, want bool, what string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		_, err := itGet(proxy, "https://www.google.com/generate_204", 15*time.Second)
		if (err == nil) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: access=%v, want %v (last error: %v)", what, err == nil, want, err)
		}
		time.Sleep(2 * time.Second)
	}
}

func TestIntegrationCore(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	agentDir, xrayDir := itAgents(t)
	v := itStartVPS(t)
	password := itRandHex(16)
	itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
	itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")

	// The admin app.
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "admin"), AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "core-it"}, nil)
	start := time.Now()
	_, end := a.runOp("server.add", map[string]any{"operation_id": "it-add", "host": "127.0.0.1", "port": v.sshPort,
		"name": "vps1", "vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
	o := decodeEnd(t, end)
	if o.Error != nil {
		for _, e := range opEvents(rec.all(), "it-add") {
			t.Log(e.Raw)
		}
		t.Fatalf("server.add: %s: %s", o.Error.Code, o.Error.Message)
	}
	t.Logf("server.add took %s: %s", time.Since(start).Round(time.Second), o.Result)
	steps := map[string]string{}
	for _, e := range opEvents(rec.all(), "it-add") {
		var p struct {
			Step *provision.Event `json:"step"`
			Log  string           `json:"log"`
		}
		json.Unmarshal(e.Data, &p)
		if p.Step != nil && p.Step.Status != provision.Running && p.Step.Status != provision.Progress {
			steps[p.Step.Step] = string(p.Step.Status) + ": " + p.Step.Message
		}
		if strings.Contains(e.Raw, password) {
			t.Fatal("password in an event")
		}
	}
	t.Logf("steps: %d finished", len(steps))
	if !strings.HasPrefix(steps["xray"], "done: uploaded") || !strings.HasPrefix(steps["records"], "done") || !strings.HasPrefix(steps["self-check"], "done") {
		t.Fatalf("steps: %v", steps)
	}

	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

	// The client app: its own directory and storage key.
	brec := newRecorder(t)
	bcfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "client")})
	bcore, err := Open(string(bcfg), newKey(), brec)
	if err != nil {
		t.Fatal(err)
	}
	b := &testCore{Core: bcore, t: t, rec: brec}
	t.Cleanup(bcore.Close)
	start = time.Now()
	var ps profileState
	b.must("profile.accept", map[string]any{"link": dev.Invite.Link}, &ps)
	if ps.DeviceID != dev.DeviceID || ps.Status.State != "active" {
		t.Fatalf("profile.accept: %+v", ps)
	}
	t.Logf("enrolled in %s", time.Since(start).Round(time.Millisecond))

	socks := fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	var vs struct {
		State  string `json:"state"`
		Source string `json:"source"`
	}
	b.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": socks}, &vs)
	if vs.State != "running" || vs.Source != "enrolled" {
		t.Fatalf("vpn.start: %+v", vs)
	}
	proxy := &url.URL{Scheme: "socks5h", Host: socks}
	itWaitAccess(t, proxy, true, "after vpn.start")
	const size = 2_000_000
	if got, err := itGet(proxy, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), 60*time.Second); err != nil || got != size {
		t.Fatalf("download through the tunnel: %d bytes, %v", got, err)
	}
	// Counters reach the app as vpn.stats events.
	b.rec.wait(10*time.Second, func(e event) bool {
		var s struct {
			Downlink int64 `json:"downlink"`
		}
		return e.Type == "vpn.stats" && json.Unmarshal(e.Data, &s) == nil && s.Downlink >= size
	})

	// The node counts usage every 10 s; the admin sees it.
	deadline := time.Now().Add(60 * time.Second)
	for {
		var usage struct {
			Rows []struct {
				DeviceID string `json:"device_id"`
				Up       uint64 `json:"up"`
				Down     uint64 `json:"down"`
			} `json:"rows"`
		}
		a.must("usage.list", nil, &usage)
		var total uint64
		for _, r := range usage.Rows {
			if r.DeviceID == dev.DeviceID {
				total += r.Up + r.Down
			}
		}
		if total >= size {
			t.Logf("admin sees %d bytes for the device", total)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("usage did not reach %d: %d", size, total)
		}
		time.Sleep(5 * time.Second)
	}
	// Refresh through the running engine.
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "active" || ps.Usage.DeviceUp+ps.Usage.DeviceDown < size {
		t.Fatalf("profile.refresh: %+v", ps)
	}

	// Pause: traffic stops, the client app learns why.
	a.must("client.pause", map[string]any{"client": "alice"}, nil)
	itWaitAccess(t, proxy, false, "after pause")
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "paused" || ps.Status.Reason != "client_paused" {
		t.Fatalf("profile while paused: %+v", ps)
	}
	t.Logf("while paused: %+v", ps.Status)
	var devs struct {
		Devices []deviceInfo `json:"devices"`
	}
	a.must("device.list", nil, &devs)
	if len(devs.Devices) != 1 || devs.Devices[0].EnrolledAt == nil || devs.Devices[0].Allowed {
		t.Fatalf("device.list while paused: %+v", devs)
	}
	b.must("vpn.stop", nil, &vs)
	if vs.State != "stopped" {
		t.Fatalf("vpn.stop: %+v", vs)
	}
	var states []string
	for _, e := range b.rec.all() {
		if e.Type == "vpn.state" {
			var s struct{ State string }
			json.Unmarshal(e.Data, &s)
			states = append(states, s.State)
		}
	}
	t.Logf("vpn.state events: %v", states)
}
