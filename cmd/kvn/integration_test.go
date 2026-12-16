//go:build integration

// End-to-end test: provision a systemd Debian container ("VPS") over SSH
// with the real provisioner, create a client and device with the CLI, pass
// traffic through the tunnel with a real xray client, check usage
// accounting and that pausing the client cuts access, including a download
// that is already running, while another client keeps working.
//
// TestIntegrationSudo provisions stock-install-like containers (no root
// password, root password login refused) starting from a normal sudo user.
//
// TestIntegrationRecovery recovers a lost admin home through root access
// to the node by moving it to a new root key (docs/ARCHITECTURE.md 5.5).
//
// Run with: make integration (or make integration-clean).
// Needs Docker and Internet access (apt mirrors, the Reality camouflage
// site and the traffic target). The "VPS" containers resolve GitHub to
// 127.0.0.1: the node must not need it, xray is uploaded from this
// machine.
//
// By default ("fast" mode) the VPS image has the provisioner's apt packages
// (provision.Packages) pre-installed, so repeated runs reuse the Docker
// layer cache and the package step finds everything present.
//
// Env: KVN_IT_CLEAN=1     bare image: the provisioner installs the packages itself
//
//	KVN_XRAY_CACHE     directory with the pinned release zips (node and client
//	                   archives; else they are downloaded once into the user
//	                   cache dir, kvn/it-xray/<version>)
//	KVN_XRAY_BIN       local xray binary for the client
//	KVN_IT_BASE        base image (default debian:12; e.g. ubuntu:24.04)
//	KVN_IT_SKIP_UPGRADE  1: skip apt-get upgrade during provisioning, 0: run it;
//	                   default: skipped in fast mode, run with KVN_IT_CLEAN=1
//	KVN_IT_KEEP=1      keep the container and image after the test
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
	"kvn/internal/version"
	"kvn/internal/vless"
	"kvn/internal/xraydist"
)

// Client-side xray archives (same pinned release as the server).
var clientXray = map[string]version.XrayAsset{
	"darwin/arm64": {Name: "Xray-macos-arm64-v8a.zip", SHA256: "233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26"},
	"darwin/amd64": {Name: "Xray-macos-64.zip", SHA256: "488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0"},
	"linux/amd64":  version.XrayAssets["amd64"],
	"linux/arm64":  version.XrayAssets["arm64"],
}

func sh(t *testing.T, stdin string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func mustSh(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	out, err := sh(t, stdin, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// itClean reports whether the bare VPS image is used (KVN_IT_CLEAN=1).
func itClean() bool { return os.Getenv("KVN_IT_CLEAN") == "1" }

// githubHosts resolve to 127.0.0.1 inside the VPS containers.
var githubHosts = []string{"github.com", "api.github.com", "codeload.github.com",
	"objects.githubusercontent.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"}

// xraySource finds pinned xray archives for the test: $KVN_XRAY_CACHE,
// else a persistent cache in the user cache dir (downloaded once).
func xraySource(t *testing.T) *xraydist.Source {
	t.Helper()
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	return &xraydist.Source{Override: os.Getenv(xraydist.EnvOverride),
		Cache: filepath.Join(base, "kvn", "it-xray", version.Xray)}
}

// nodeXray makes the CLI under test find the node's xray archive without
// a download: KVN_XRAY_CACHE as given, or pointed at the test cache after
// filling it.
func nodeXray(t *testing.T, goarch string) {
	t.Helper()
	if os.Getenv(xraydist.EnvOverride) != "" {
		return
	}
	src := xraySource(t)
	if _, err := src.NodeBinary(context.Background(), goarch, func(m string) { t.Log(m) }); err != nil {
		t.Fatal(err)
	}
	t.Setenv(xraydist.EnvOverride, src.Cache)
}

func xrayClientBin(t *testing.T) string {
	if p := os.Getenv("KVN_XRAY_BIN"); p != "" {
		return p
	}
	asset, ok := clientXray[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		t.Skipf("no pinned xray client for %s/%s; set KVN_XRAY_BIN", runtime.GOOS, runtime.GOARCH)
	}
	data, err := xraySource(t).Archive(context.Background(), asset, func(m string) { t.Log(m) })
	if err != nil {
		t.Fatal(err)
	}
	bin, err := xraydist.Extract(data, xraydist.BinaryName)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(p, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func needDocker(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
}

// buildAgent builds kvn-agent for the Docker host's architecture into a
// temp dir and returns the dir. It also makes the node's xray archive
// available to the CLI (nodeXray).
func buildAgent(t *testing.T) string {
	t.Helper()
	arch := strings.TrimSpace(mustSh(t, "", "docker", "info", "--format", "{{.Architecture}}"))
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	if goarch == "" {
		t.Fatalf("unsupported docker arch %q", arch)
	}
	agentDir := t.TempDir()
	build := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(agentDir, "kvn-agent-linux-"+goarch), "../kvn-agent")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v\n%s", err, out)
	}
	nodeXray(t, goarch)
	return agentDir
}

// vps is a running "VPS" container.
type vps struct {
	container          string
	sshPort, vlessPort int
}

// startVPS builds test/vps with the given extra build args, starts it with
// GitHub unreachable and waits for sshd. The container and image are
// removed at cleanup unless KVN_IT_KEEP=1 (the build cache is kept).
func startVPS(t *testing.T, buildArgs ...string) *vps {
	t.Helper()
	return startVPSOn(t, "", buildArgs...)
}

// startVPSOn is startVPS on a Docker network ("": the default bridge).
func startVPSOn(t *testing.T, network string, buildArgs ...string) *vps {
	t.Helper()
	id := randHex(4)
	image := "kvn-it-vps:" + id
	container := "kvn-it-" + id
	keep := os.Getenv("KVN_IT_KEEP") == "1"
	base := os.Getenv("KVN_IT_BASE")
	if base == "" {
		base = "debian:12"
	}
	if !itClean() {
		buildArgs = append(buildArgs, "PACKAGES="+strings.Join(provision.Packages, " "))
	}
	t.Logf("building VPS image from %s %v", base, buildArgs)
	start := time.Now()
	args := []string{"build", "-q", "--build-arg", "BASE=" + base}
	for _, a := range buildArgs {
		args = append(args, "--build-arg", a)
	}
	mustSh(t, "", "docker", append(args, "-t", image, "../../test/vps")...)
	t.Logf("VPS image built in %s", time.Since(start).Round(time.Second))
	if !keep {
		t.Cleanup(func() { sh(t, "", "docker", "rmi", "-f", image) })
	}
	v := &vps{container: container, sshPort: freeTCPPort(t), vlessPort: freeTCPPort(t)}
	runArgs := []string{"run", "-d", "--name", container, "--hostname", "kvn-vps",
		"--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
		"-p", fmt.Sprintf("127.0.0.1:%d:22", v.sshPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", v.vlessPort, v.vlessPort)}
	if network != "" {
		runArgs = append(runArgs, "--network", network)
	}
	for _, h := range githubHosts {
		runArgs = append(runArgs, "--add-host", h+":127.0.0.1")
	}
	mustSh(t, "", "docker", append(runArgs, image)...)
	if keep {
		t.Logf("keeping container %s", container)
	} else {
		t.Cleanup(func() { sh(t, "", "docker", "rm", "-f", container) })
	}
	// Wait for systemd and sshd.
	deadline := time.Now().Add(90 * time.Second)
	for {
		out, _ := sh(t, "", "docker", "exec", container, "systemctl", "is-active", "ssh.service")
		if strings.TrimSpace(out) == "active" {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := sh(t, "", "docker", "logs", container)
			t.Fatalf("sshd did not start: %s\n%s", out, logs)
		}
		time.Sleep(time.Second)
	}
	for _, h := range githubHosts {
		if f := strings.Fields(mustSh(t, "", "docker", "exec", container, "getent", "ahosts", h)); len(f) == 0 || f[0] != "127.0.0.1" {
			t.Fatalf("%s is not blocked in the VPS: %v", h, f)
		}
	}
	return v
}

func (v *vps) addr() string { return fmt.Sprintf("127.0.0.1:%d", v.sshPort) }

// addArgs is "kvn server add" for this VPS, password on stdin.
func (v *vps) addArgs(agentDir string, extra ...string) []string {
	args := []string{"server", "add", "--host", "127.0.0.1", "--port", strconv.Itoa(v.sshPort),
		"--name", "vps1", "--vless-port", strconv.Itoa(v.vlessPort), "--agent-dir", agentDir, "--password-stdin"}
	if skip := os.Getenv("KVN_IT_SKIP_UPGRADE"); skip == "1" || skip == "" && !itClean() {
		args = append(args, "--skip-upgrade")
	}
	return append(args, extra...)
}

// newCLI returns helpers running the CLI in-process against home.
func newCLI(t *testing.T, home string) (cli func(stdin string, args ...string) (string, string, int), mustCLI func(stdin string, args ...string) string) {
	cli = func(stdin string, args ...string) (string, string, int) {
		t.Helper()
		var out, errb bytes.Buffer
		code := run(context.Background(), append([]string{"--home", home}, args...), strings.NewReader(stdin), &out, &errb)
		t.Logf("kvn %s -> %d\n%s", strings.Join(args, " "), code, indent(errb.String()))
		return out.String(), errb.String(), code
	}
	mustCLI = func(stdin string, args ...string) string {
		t.Helper()
		out, _, code := cli(stdin, args...)
		if code != 0 {
			t.Fatalf("kvn %s failed", strings.Join(args, " "))
		}
		return out
	}
	return cli, mustCLI
}

// passwordLoginRefused fails the test if user can still log in with password.
func passwordLoginRefused(t *testing.T, v *vps, user, password string) {
	t.Helper()
	pwCfg := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}
	if c, err := ssh.Dial("tcp", v.addr(), pwCfg); err == nil {
		c.Close()
		t.Fatalf("password login as %s still works after provisioning", user)
	} else {
		t.Logf("password login as %s refused as expected: %v", user, err)
	}
}

func TestIntegration(t *testing.T) {
	needDocker(t)
	agentDir := buildAgent(t)
	xrayClient := xrayClientBin(t)

	// The "VPS".
	v := startVPS(t)
	vlessPort := v.vlessPort
	password := randHex(16)
	mustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
	mustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")

	cli, mustCLI := newCLI(t, t.TempDir())
	mustCLI("", "init", "--name", "it")
	addArgs := v.addArgs(agentDir)
	start := time.Now()
	out, errOut, code := cli(password+"\n", addArgs...)
	if code != 0 {
		t.Fatal("first provisioning failed")
	}
	nodeID := strings.TrimSpace(out)
	t.Logf("first provisioning took %s", time.Since(start).Round(time.Second))
	// xray was uploaded from here (GitHub is blocked in the container).
	if !strings.Contains(errOut, "[ok] Install xray-core "+version.Xray+": uploaded") ||
		!strings.Contains(errOut, "sha256 verified on the node; Xray "+version.Xray+" ") {
		t.Fatal("xray was not uploaded and verified")
	}

	// Password login must now be refused.
	passwordLoginRefused(t, v, "root", password)

	// Idempotence: run again, now key-only, with an empty password.
	start = time.Now()
	_, errOut, code = cli("\n", addArgs...)
	if code != 0 {
		t.Fatal("second provisioning failed")
	}
	if !strings.Contains(errOut, "re-adopted") {
		t.Fatal("second run did not detect the existing installation")
	}
	if !strings.Contains(errOut, "[--] Install xray-core "+version.Xray+": xray "+version.Xray+" already installed") {
		t.Fatal("second run did not skip the xray upload")
	}
	t.Logf("second provisioning took %s", time.Since(start).Round(time.Second))
	if out := mustCLI("", "server", "list"); !strings.Contains(out, nodeID) {
		t.Fatalf("server list lacks node %s:\n%s", nodeID, out)
	}

	mustCLI("", "client", "add", "alice", "--max-devices", "2")
	link := strings.TrimSpace(strings.Split(mustCLI("", "device", "add", "alice", "--name", "laptop"), "\n")[0])
	t.Logf("link: %s", redactLink(link))
	l, err := vless.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if l.Host != "127.0.0.1" || l.Port != vlessPort {
		t.Fatalf("unexpected link endpoint %s:%d", l.Host, l.Port)
	}

	// Local xray client exposing SOCKS5.
	socksPort, clientLog := startXrayClient(t, xrayClient, l)
	proxied := func(target string) (int64, error) { return proxiedGet(socksPort, target) }
	const target = "https://speed.cloudflare.com/__down?bytes=2000000"
	var got int64
	for i := 0; ; i++ {
		got, err = proxied(target)
		if err == nil {
			break
		}
		if i == 10 {
			t.Fatalf("no traffic through the tunnel: %v\nclient log:\n%s", err, clientLog())
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("downloaded %d bytes through the tunnel", got)

	// Loopback services of the node must not be reachable through the tunnel.
	if _, err := proxied("http://127.0.0.1:7070/v1/info"); err == nil {
		t.Fatal("agent API reachable through the VPN tunnel")
	} else {
		t.Logf("loopback blocked as expected: %v", err)
	}

	// Usage must show the download for this device.
	usageOf := func() uint64 {
		out := mustCLI("", "usage", "--json")
		var rows []usageRow
		if err := json.Unmarshal([]byte(out), &rows); err != nil {
			t.Fatalf("usage json: %v\n%s", err, out)
		}
		var total uint64
		for _, r := range rows {
			if r.DeviceName == "laptop" {
				total += r.Up + r.Down
			}
		}
		return total
	}
	var used uint64
	deadline := time.Now().Add(60 * time.Second)
	for {
		if used = usageOf(); used >= 2000000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("usage did not reach 2 MB: %d", used)
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("usage for device: %d bytes", used)

	// Restarting the agent (which also restarts xray) must neither lose
	// nor double count.
	mustSh(t, "", "docker", "exec", v.container, "systemctl", "restart", "kvn-agent.service")
	time.Sleep(15 * time.Second)
	if after := usageOf(); after < used || after > used+100000 {
		t.Fatalf("usage after agent restart = %d, before %d", after, used)
	}
	if _, err := proxied(target); err != nil {
		t.Fatalf("tunnel broken after agent restart: %v", err)
	}
	deadline = time.Now().Add(60 * time.Second)
	for {
		u := usageOf()
		if u >= used+2000000 {
			if u > used+2500000 {
				t.Fatalf("usage jumped from %d to %d after one 2 MB download", used, u)
			}
			used = u
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("usage did not grow after agent restart: %d -> %d", used, u)
		}
		time.Sleep(5 * time.Second)
	}

	if out := mustCLI("", "server", "status"); !strings.Contains(out, "xray running: true") {
		t.Fatalf("server status:\n%s", out)
	}

	// A second client, active while alice is paused.
	mustCLI("", "client", "add", "bob")
	bobLink, err := vless.Parse(strings.TrimSpace(strings.Split(mustCLI("", "device", "add", "bob", "--name", "bobphone"), "\n")[0]))
	if err != nil {
		t.Fatal(err)
	}
	bobSocks, _ := startXrayClient(t, xrayClient, bobLink)
	waitAccess(t, bobSocks, true, 30*time.Second, "bob before alice's pause")

	// Pausing must also cut a download that is already running: start a
	// long, slowly read download for alice, then pause her.
	slow := startSlowDownload(t, socksPort)
	mustCLI("", "client", "pause", "alice")
	paused := time.Now()
	// From now on read at full speed: several MB sit in buffers along the
	// path (server socket, Docker port forwarder, client xray, SOCKS), and
	// a cut stream ends once they are drained. A stream that survived the
	// pause would instead run on at full speed to the end.
	atPause := slow.got.Load()
	slow.fast.Store(true)
	select {
	case err := <-slow.done:
		if slow.got.Load() >= slowSize {
			t.Fatal("slow download completed despite the pause")
		}
		t.Logf("running download cut %s after pause (%d bytes before, %d drained after): %v",
			time.Since(paused).Round(100*time.Millisecond), atPause, slow.got.Load()-atPause, err)
	case <-time.After(30 * time.Second):
		t.Fatalf("download still running 30s after pause (%d bytes before, %d after)", atPause, slow.got.Load()-atPause)
	}
	// Bob reconnects on his own (xray was restarted to cut alice).
	waitAccess(t, bobSocks, true, 30*time.Second, "bob after alice's pause")

	// Pause cuts access for new connections.
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, err := proxied("https://www.google.com/generate_204"); err != nil {
			t.Logf("access cut after pause: %v", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client still has access 30s after pause")
		}
		time.Sleep(2 * time.Second)
	}
	if out := mustCLI("", "device", "list"); !strings.Contains(out, "blocked: client paused") {
		t.Fatalf("device list after pause:\n%s", out)
	}
	// Resume restores it.
	mustCLI("", "client", "resume", "alice")
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, err := proxied("https://www.google.com/generate_204"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no access 30s after resume")
		}
		time.Sleep(2 * time.Second)
	}

	// Revoking the device cuts access too.
	mustCLI("", "device", "revoke", "laptop")
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, err := proxied("https://www.google.com/generate_204"); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("revoked device still has access")
		}
		time.Sleep(2 * time.Second)
	}

	// xray on the node starts without deprecation warnings.
	if out, _ := sh(t, "", "docker", "exec", v.container, "sh", "-c", "journalctl -u kvn-xray --no-pager | grep -i deprecated"); strings.TrimSpace(out) != "" {
		t.Fatalf("xray logs deprecation warnings:\n%s", out)
	}

	// Some diagnostics for the report.
	out, _ = sh(t, "", "docker", "exec", v.container, "sh", "-c",
		"sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc; nft list table inet kvn | head -20; "+
			"fail2ban-client status sshd | head -5; systemctl is-active kvn-agent kvn-xray kvn-firewall unattended-upgrades; "+
			"ls -l /etc/kvn /var/lib/kvn; journalctl -u kvn-agent --no-pager | tail -n 15")
	t.Logf("node diagnostics:\n%s", indent(out))
}

// startXrayClient runs a local xray client for a link and returns its
// SOCKS5 port and a function returning its log.
func startXrayClient(t *testing.T, bin string, l *vless.Link) (int, func() string) {
	t.Helper()
	socksPort := freeTCPPort(t)
	cfg, err := vless.ClientConfig(l, socksPort)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	os.WriteFile(cfgPath, cfg, 0o600)
	var log syncBuffer
	xc := exec.Command(bin, "run", "-c", cfgPath)
	xc.Stdout, xc.Stderr = &log, &log
	if err := xc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { xc.Process.Kill(); xc.Wait() })
	return socksPort, log.String
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func socksClient(socksPort int, timeout time.Duration) *http.Client {
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", socksPort)}),
		DisableKeepAlives: true}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// proxiedGet downloads target through the SOCKS5 proxy.
func proxiedGet(socksPort int, target string) (int64, error) {
	resp, err := socksClient(socksPort, 30*time.Second).Get(target)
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

// waitAccess waits until a new connection through the proxy works (or,
// with want false, fails).
func waitAccess(t *testing.T, socksPort int, want bool, timeout time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_, err := proxiedGet(socksPort, "https://www.google.com/generate_204")
		if (err == nil) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: access=%v after %s, want %v (last error: %v)", what, err == nil, timeout, want, err)
		}
		time.Sleep(2 * time.Second)
	}
}

const slowSize = 50_000_000

type slowDownload struct {
	got  atomic.Int64
	fast atomic.Bool // stop throttling
	done chan error
}

// startSlowDownload starts a 50 MB download read at about 300 KB/s (so it
// would take minutes) and returns once data is flowing.
func startSlowDownload(t *testing.T, socksPort int) *slowDownload {
	t.Helper()
	d := &slowDownload{done: make(chan error, 1)}
	go func() {
		resp, err := socksClient(socksPort, 0).Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", slowSize))
		if err != nil {
			d.done <- err
			return
		}
		defer resp.Body.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			d.got.Add(int64(n))
			if err != nil {
				d.done <- err
				return
			}
			if !d.fast.Load() {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
	deadline := time.Now().Add(60 * time.Second)
	for d.got.Load() < 500_000 {
		select {
		case err := <-d.done:
			t.Fatalf("slow download ended early after %d bytes: %v", d.got.Load(), err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow download does not start (%d bytes)", d.got.Load())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return d
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
}

// redactLink hides the credential part of a link in logs.
func redactLink(s string) string {
	if i := strings.Index(s, "@"); i > 0 && strings.HasPrefix(s, "vless://") {
		return "vless://<uuid>" + s[i:]
	}
	return s
}

// TestIntegrationSudo: the initial login is a normal user with sudo; root
// has no password. Checks that the server ends up provisioned and managed
// as root with the cluster key, that a re-run (now key-only) is idempotent,
// and that failures are explained without leaking the password. With
// NOPASSWD sudo the login is the user's own passphrase-protected key
// (--identity with --identity-passphrase-file), no password.
func TestIntegrationSudo(t *testing.T) {
	needDocker(t)
	agentDir := buildAgent(t)
	for _, c := range []struct {
		name      string
		rootLogin string // sshd PermitRootLogin
		nopasswd  bool   // sudo without password
		negative  bool   // also check the failure messages
		encKey    bool   // log in with a passphrase-protected key (issue #9), not the password
	}{
		{name: "prohibit-password", rootLogin: "prohibit-password", negative: true},
		{name: "no-nopasswd", rootLogin: "no", nopasswd: true, encKey: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := startVPS(t, "VARIANT=sudo", "ROOT_LOGIN="+c.rootLogin)
			password := randHex(16)
			mustSh(t, "kvnadmin:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
			if c.nopasswd {
				mustSh(t, "kvnadmin ALL=(ALL) NOPASSWD:ALL\n", "docker", "exec", "-i", v.container,
					"sh", "-c", "cat > /etc/sudoers.d/kvnadmin && chmod 0440 /etc/sudoers.d/kvnadmin")
			}
			home := t.TempDir()
			cli, mustCLI := newCLI(t, home)
			mustCLI("", "init", "--name", "it")
			noSecret := func(s string) {
				t.Helper()
				if strings.Contains(s, password) {
					t.Fatal("password leaked into CLI output")
				}
			}

			if c.negative {
				// Root with a password: rejected, with a hint to use --user.
				out, errOut, code := cli(password+"\n", v.addArgs(agentDir)...)
				noSecret(out + errOut)
				if code == 0 || !strings.Contains(errOut, "root password login may be disabled") ||
					!strings.Contains(errOut, "root may have no password") || !strings.Contains(errOut, "--user") {
					t.Fatalf("root login failure not explained (code %d)", code)
				}
				// A user without sudo rights.
				other := randHex(16)
				mustSh(t, "", "docker", "exec", v.container, "useradd", "-m", "-s", "/bin/bash", "kvnplain")
				mustSh(t, "kvnplain:"+other+"\n", "docker", "exec", "-i", v.container, "chpasswd")
				out, errOut, code = cli(other+"\n", v.addArgs(agentDir, "--user", "kvnplain")...)
				if strings.Contains(out+errOut, other) {
					t.Fatal("password leaked into CLI output")
				}
				if code == 0 || !strings.Contains(errOut, "kvnplain may not run commands as root with sudo") {
					t.Fatalf("missing sudo rights not explained (code %d)", code)
				}
				// Wrong password for the sudo user.
				_, errOut, code = cli("wrong-"+password+"\n", v.addArgs(agentDir, "--user", "kvnadmin")...)
				if code == 0 || !strings.Contains(errOut, "SSH login as kvnadmin rejected") {
					t.Fatalf("wrong password not explained (code %d)", code)
				}
			}

			// First run as the sudo user.
			addArgs := v.addArgs(agentDir, "--user", "kvnadmin")
			stdin := password + "\n"
			passphrase := ""
			if c.encKey {
				// The user's own key, encrypted, authorized for kvnadmin;
				// sudo needs no password, so none is given.
				passphrase = "pp-" + randHex(12)
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
				if err != nil {
					t.Fatal(err)
				}
				sshPub, _ := ssh.NewPublicKey(pub)
				mustSh(t, string(ssh.MarshalAuthorizedKey(sshPub)), "docker", "exec", "-i", v.container, "sh", "-c",
					"install -d -m 700 -o kvnadmin -g kvnadmin /home/kvnadmin/.ssh && cat > /home/kvnadmin/.ssh/authorized_keys && "+
						"chown kvnadmin:kvnadmin /home/kvnadmin/.ssh/authorized_keys && chmod 600 /home/kvnadmin/.ssh/authorized_keys")
				keyDir := t.TempDir()
				keyFile := filepath.Join(keyDir, "id_ed25519")
				rightFile := filepath.Join(keyDir, "passphrase")
				wrongFile := filepath.Join(keyDir, "wrong")
				for f, b := range map[string][]byte{keyFile: pem.EncodeToMemory(blk), rightFile: []byte(passphrase + "\n"), wrongFile: []byte("x" + passphrase + "\n")} {
					if err := os.WriteFile(f, b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				prev := noSecret
				noSecret = func(s string) {
					t.Helper()
					prev(s)
					if strings.Contains(s, passphrase) {
						t.Fatal("key passphrase leaked into CLI output")
					}
				}
				// Without the passphrase and with a wrong one: refused
				// before connecting.
				out, errOut, code := cli("\n", append(addArgs, "--identity", keyFile)...)
				noSecret(out + errOut)
				if code == 0 || !strings.Contains(errOut, "protected by a passphrase") || strings.Contains(errOut, "Connect over SSH") {
					t.Fatalf("missing passphrase not explained (code %d)", code)
				}
				out, errOut, code = cli("\n", append(addArgs, "--identity", keyFile, "--identity-passphrase-file", wrongFile)...)
				noSecret(out + errOut)
				if code == 0 || !strings.Contains(errOut, "wrong passphrase") || strings.Contains(errOut, "Connect over SSH") {
					t.Fatalf("wrong passphrase not explained (code %d)", code)
				}
				addArgs = append(addArgs, "--identity", keyFile, "--identity-passphrase-file", rightFile)
				stdin = "\n" // no password at all
			}
			start := time.Now()
			out, errOut, code := cli(stdin, addArgs...)
			noSecret(out + errOut)
			if code != 0 {
				t.Fatal("provisioning as the sudo user failed")
			}
			nodeID := strings.TrimSpace(out)
			if !strings.Contains(errOut, "[ok] Enable root key login via sudo: cluster key authorized for root") {
				t.Fatal("bootstrap step did not run")
			}
			if c.rootLogin == "no" && !strings.Contains(errOut, "root key login enabled in /etc/ssh/sshd_config.d/00-kvn-root.conf") {
				t.Fatal("PermitRootLogin no was not handled")
			}
			t.Logf("first provisioning took %s", time.Since(start).Round(time.Second))

			// Root login with the cluster key works; passwords do not.
			h := &admin.Home{Dir: home}
			signer, _, err := h.ClusterSSH()
			if err != nil {
				t.Fatal(err)
			}
			kc, err := ssh.Dial("tcp", v.addr(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
			if err != nil {
				t.Fatalf("root key login: %v", err)
			}
			sess, err := kc.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			uid, err := sess.Output("id -u")
			sess.Close()
			kc.Close()
			if err != nil || strings.TrimSpace(string(uid)) != "0" {
				t.Fatalf("root key login: id -u = %q, %v", uid, err)
			}
			passwordLoginRefused(t, v, "kvnadmin", password)
			eff := mustSh(t, "", "docker", "exec", v.container, "sh", "-c", "sshd -T | grep -iE '^(permitrootlogin|passwordauthentication) '")
			if !strings.Contains(eff, "permitrootlogin without-password") && !strings.Contains(eff, "permitrootlogin prohibit-password") ||
				!strings.Contains(eff, "passwordauthentication no") {
				t.Fatalf("effective sshd config:\n%s", eff)
			}

			// The stored server is managed as root; the bootstrap user is not recorded.
			list, err := h.Servers()
			if err != nil || len(list) != 1 || list[0].NodeID != nodeID {
				t.Fatalf("servers = %+v, %v", list, err)
			}
			if raw, _ := sh(t, "", "grep", "-rl", "kvnadmin", home); strings.TrimSpace(raw) != "" {
				t.Fatalf("bootstrap user recorded in %s", raw)
			}
			if passphrase != "" {
				if raw, _ := sh(t, "", "grep", "-rl", passphrase, home); strings.TrimSpace(raw) != "" {
					t.Fatalf("key passphrase recorded in %s", raw)
				}
			}
			if out := mustCLI("", "server", "status"); !strings.Contains(out, "xray running: true") {
				t.Fatalf("server status:\n%s", out)
			}

			// Re-run: password login is off, root key login works, so the
			// bootstrap is skipped.
			_, errOut, code = cli("\n", addArgs...)
			if code != 0 {
				t.Fatal("second provisioning failed")
			}
			if !strings.Contains(errOut, "re-adopted") || !strings.Contains(errOut, "[--] Enable root key login via sudo") {
				t.Fatal("second run did not skip the bootstrap or did not detect the installation")
			}
		})
	}
}

// usageOf sums the usage of a device as reported through an admin home.
func usageOf(t *testing.T, mustCLI func(stdin string, args ...string) string, deviceName string) uint64 {
	t.Helper()
	out := mustCLI("", "usage", "--json")
	var rows []usageRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("usage json: %v\n%s", err, out)
	}
	var total uint64
	for _, r := range rows {
		if r.DeviceName == deviceName {
			total += r.Up + r.Down
		}
	}
	return total
}

// TestIntegrationRecovery: the admin loses the admin home (no backup) but
// still has root on the node, through a key the hoster installed. A fresh
// home re-roots the node to a new root key (a new cluster): the same
// device keeps passing traffic with its usage preserved, the old root key
// is refused, the new home's changes are enforced and the lost home's SSH
// key no longer logs in.
func TestIntegrationRecovery(t *testing.T) {
	needDocker(t)
	agentDir := buildAgent(t)
	xrayClient := xrayClientBin(t)
	v := startVPS(t)
	password := randHex(16)
	mustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
	mustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")

	home1 := t.TempDir()
	_, mustCLI1 := newCLI(t, home1)
	mustCLI1("", "init", "--name", "it")
	nodeID := strings.TrimSpace(mustCLI1(password+"\n", v.addArgs(agentDir)...))
	mustCLI1("", "client", "add", "alice")
	link, err := vless.Parse(strings.TrimSpace(strings.Split(mustCLI1("", "device", "add", "alice", "--name", "laptop"), "\n")[0]))
	if err != nil {
		t.Fatal(err)
	}
	socks, _ := startXrayClient(t, xrayClient, link)
	waitAccess(t, socks, true, 60*time.Second, "device before recovery")
	const target = "https://speed.cloudflare.com/__down?bytes=2000000"
	if _, err := proxiedGet(socks, target); err != nil {
		t.Fatalf("download before recovery: %v", err)
	}
	var before uint64
	deadline := time.Now().Add(60 * time.Second)
	for before = usageOf(t, mustCLI1, "laptop"); before < 2000000; before = usageOf(t, mustCLI1, "laptop") {
		if time.Now().After(deadline) {
			t.Fatalf("usage did not reach 2 MB: %d", before)
		}
		time.Sleep(5 * time.Second)
	}
	h1 := &admin.Home{Dir: home1}
	oldCfg, _ := h1.Config()
	oldRoot, err := h1.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	oldSSH, _, err := h1.ClusterSSH()
	if err != nil {
		t.Fatal(err)
	}

	// The admin home is lost; password login was disabled by provisioning.
	if err := os.RemoveAll(home1); err != nil {
		t.Fatal(err)
	}
	// The admin's own key, installed by the hoster for root.
	keyPEM, keyLine, err := sshx.GenerateKey("me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id_ed25519")
	os.WriteFile(keyFile, keyPEM, 0o600)
	mustSh(t, string(keyLine)+"\n", "docker", "exec", "-i", v.container, "sh", "-c", "cat >> /root/.ssh/authorized_keys")

	home2 := t.TempDir()
	cli2, mustCLI2 := newCLI(t, home2)
	start := time.Now()
	out, errOut, code := cli2("", "admin", "recover", "--host", "127.0.0.1", "--port", strconv.Itoa(v.sshPort), "--identity", keyFile)
	if code != 0 {
		t.Fatal("recovery failed")
	}
	t.Logf("recovery took %s", time.Since(start).Round(time.Second))
	h2 := &admin.Home{Dir: home2}
	cfg2, err := h2.Config()
	newID := strings.TrimSpace(out)
	if err != nil || cfg2.ClusterID != newID || newID == oldCfg.ClusterID || cfg2.ClusterName != "it" {
		t.Fatalf("recovered config = %+v, %v (old cluster %s)", cfg2, err, oldCfg.ClusterID)
	}
	for _, want := range []string{"Removed 1 old kvn cluster SSH key", "NEW cluster", "old cluster id: " + oldCfg.ClusterID, "root key " + oldCfg.ClusterID + " loses access"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("recover output lacks %q", want)
		}
	}
	if out := mustSh(t, "", "docker", "exec", v.container, "sh", "-c", "ls /var/lib/kvn/"); !strings.Contains(out, "kvn.db.pre-reroot-") {
		t.Fatalf("no database backup on the node:\n%s", out)
	}
	if out := mustCLI2("", "server", "list"); !strings.Contains(out, nodeID) || !strings.Contains(out, "vps1") {
		t.Fatalf("server list:\n%s", out)
	}
	if out := mustCLI2("", "admin", "list"); !strings.Contains(out, newID+"  root") || !strings.Contains(out, "this home") || strings.Contains(out, oldCfg.ClusterID) {
		t.Fatalf("admin list:\n%s", out)
	}
	if out := mustCLI2("", "device", "list"); !strings.Contains(out, "laptop") || !strings.Contains(out, "allowed") {
		t.Fatalf("device list:\n%s", out)
	}
	// The same device, unchanged on the client side, passes traffic and
	// keeps its usage.
	waitAccess(t, socks, true, 60*time.Second, "device after recovery")
	if after := usageOf(t, mustCLI2, "laptop"); after < before {
		t.Fatalf("usage after recovery %d < %d before", after, before)
	} else {
		t.Logf("usage before recovery %d, after %d", before, after)
	}
	if _, err := proxiedGet(socks, target); err != nil {
		t.Fatalf("download after recovery: %v", err)
	}

	// A record signed by the old root key is refused by the agent.
	newSSH, _, err := h2.ClusterSSH()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := sshx.Dial(context.Background(), sshx.Target{Host: "127.0.0.1", Port: v.sshPort, User: "root"},
		[]ssh.AuthMethod{ssh.PublicKeys(newSSH)}, ssh.InsecureIgnoreHostKey())
	if err != nil {
		t.Fatal(err)
	}
	rep2, err := h2.Replica()
	if err != nil {
		t.Fatal(err)
	}
	alice := rep2.List(model.KindClient)[0]
	forged := state.Record{Kind: model.KindClient, ID: alice.ID, Version: state.HLC{Wall: time.Now().Add(time.Hour).UnixMilli()},
		Payload: []byte(`{"name":"alice","status":"paused"}`)}
	forged.Sign(oldRoot)
	resp, err := agentapi.NewClient("", sc.DialContext).Apply(context.Background(), agentapi.ApplyRequest{Records: []state.Record{forged}})
	sc.Close()
	if err != nil || len(resp.Rejected) != 1 || !strings.Contains(resp.Rejected[0].Error, "not a granted admin") {
		t.Fatalf("record by the old root key: %+v, %v", resp, err)
	}
	waitAccess(t, socks, true, 10*time.Second, "after a pause signed by the old root key")

	// The lost home's SSH key no longer opens root; the hoster key does.
	sshLogin := func(s ssh.Signer) error {
		c, err := ssh.Dial("tcp", v.addr(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := sshLogin(oldSSH); err == nil {
		t.Fatal("the lost home's cluster SSH key still logs in as root")
	}
	if k, _ := ssh.ParsePrivateKey(keyPEM); sshLogin(k) != nil {
		t.Fatal("recovery removed the admin's own key")
	}

	// The new home manages the existing client, also after an agent restart.
	mustCLI2("", "client", "pause", "alice")
	waitAccess(t, socks, false, 30*time.Second, "after pause by the new home")
	mustSh(t, "", "docker", "exec", v.container, "systemctl", "restart", "kvn-agent.service")
	time.Sleep(5 * time.Second)
	mustCLI2("", "client", "resume", "alice")
	waitAccess(t, socks, true, 30*time.Second, "after resume by the new home")
	if out, _ := sh(t, "", "docker", "exec", v.container, "sh", "-c", "journalctl -u kvn-agent --no-pager | grep -i rejected | tail -5"); strings.TrimSpace(out) != "" {
		t.Logf("agent rejections:\n%s", indent(out))
	}
}
