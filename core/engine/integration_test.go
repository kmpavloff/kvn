//go:build integration

// End-to-end test of the client engine against a real node: provision a
// systemd Debian container ("VPS") with the real provisioner through the
// kvn CLI binary, create a client and device, run the engine in proxy mode
// from the generated vless:// link, download through it, check the node's
// usage counter and that pausing the client cuts access.
//
// Helpers are adapted from cmd/kvn/integration_test.go (that file is not
// importable: package main, in another module).
//
// Run with: go test -tags integration -run Integration -v -timeout 60m ./engine
// (from core/). Needs Docker and Internet access.
//
// Env: KVN_IT_BASE           base image (default debian:12)
//
//	KVN_IT_SKIP_UPGRADE=1  skip apt-get upgrade during provisioning
//	KVN_IT_KEEP=1          keep the container and image
package engine

import (
	"bytes"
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
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// repoRoot is the kvn repository (core/engine -> ../..).
var repoRoot = func() string { p, _ := filepath.Abs("../.."); return p }()

func itSh(t *testing.T, stdin string, name string, args ...string) (string, error) {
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

func itMustSh(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	out, err := itSh(t, stdin, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func itRandHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// itBuild builds the kvn CLI for this machine and kvn-agent for the Docker
// host's architecture from the repository root, into temp dirs.
func itBuild(t *testing.T) (cli, agentDir string) {
	t.Helper()
	arch := strings.TrimSpace(itMustSh(t, "", "docker", "info", "--format", "{{.Architecture}}"))
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	if goarch == "" {
		t.Fatalf("unsupported docker arch %q", arch)
	}
	agentDir = t.TempDir()
	cli = filepath.Join(t.TempDir(), "kvn")
	for _, b := range []struct {
		out, pkg string
		env      []string
	}{
		{filepath.Join(agentDir, "kvn-agent-linux-"+goarch), "./cmd/kvn-agent", []string{"GOOS=linux", "GOARCH=" + goarch, "CGO_ENABLED=0"}},
		{cli, "./cmd/kvn", []string{"GOOS=" + runtime.GOOS, "GOARCH=" + runtime.GOARCH}},
	} {
		cmd := exec.Command("go", "build", "-trimpath", "-o", b.out, b.pkg)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), b.env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}
	return cli, agentDir
}

type itVPS struct {
	container          string
	sshPort, vlessPort int
}

// itStartVPS builds test/vps, starts it and waits for sshd. Names differ
// from cmd/kvn's test (kvn-core-it-*) so both can run concurrently.
func itStartVPS(t *testing.T) *itVPS {
	t.Helper()
	id := itRandHex(4)
	image := "kvn-core-it-vps:" + id
	container := "kvn-core-it-" + id
	keep := os.Getenv("KVN_IT_KEEP") == "1"
	base := os.Getenv("KVN_IT_BASE")
	if base == "" {
		base = "debian:12"
	}
	itMustSh(t, "", "docker", "build", "-q", "--build-arg", "BASE="+base, "-t", image, filepath.Join(repoRoot, "test/vps"))
	if !keep {
		t.Cleanup(func() { itSh(t, "", "docker", "rmi", "-f", image) })
	}
	v := &itVPS{container: container, sshPort: freeTCP(t), vlessPort: freeTCP(t)}
	itMustSh(t, "", "docker", "run", "-d", "--name", container, "--hostname", "kvn-vps",
		"--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
		"-p", fmt.Sprintf("127.0.0.1:%d:22", v.sshPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", v.vlessPort, v.vlessPort),
		image)
	if !keep {
		t.Cleanup(func() { itSh(t, "", "docker", "rm", "-f", container) })
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		out, _ := itSh(t, "", "docker", "exec", container, "systemctl", "is-active", "ssh.service")
		if strings.TrimSpace(out) == "active" {
			return v
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshd did not start: %s", out)
		}
		time.Sleep(time.Second)
	}
}

func freeTCP(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func proxiedGet(proxy *url.URL, target string) (int64, error) {
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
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

func TestIntegrationEngine(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	cliBin, agentDir := itBuild(t)
	v := itStartVPS(t)
	password := itRandHex(16)
	itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
	itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")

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
	kvn("", "init", "--name", "core-it")
	add := []string{"server", "add", "--host", "127.0.0.1", "--port", strconv.Itoa(v.sshPort), "--name", "vps1",
		"--vless-port", strconv.Itoa(v.vlessPort), "--agent-dir", agentDir, "--password-stdin"}
	if os.Getenv("KVN_IT_SKIP_UPGRADE") == "1" {
		add = append(add, "--skip-upgrade")
	}
	start := time.Now()
	kvn(password+"\n", add...)
	t.Logf("provisioning took %s", time.Since(start).Round(time.Second))
	kvn("", "client", "add", "alice")
	link := strings.TrimSpace(strings.Split(kvn("", "device", "add", "alice", "--name", "laptop"), "\n")[0])

	// The engine, from the link, in proxy mode.
	prof, err := ProfileFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	e := New(rec)
	opts := NewOptions()
	opts.SocksListen = fmt.Sprintf("127.0.0.1:%d", freeTCP(t))
	opts.HTTPListen = fmt.Sprintf("127.0.0.1:%d", freeTCP(t))
	if err := e.Start(prof, opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	socks := &url.URL{Scheme: "socks5h", Host: opts.SocksListen}
	httpProxy := &url.URL{Scheme: "http", Host: opts.HTTPListen}

	const size = 3_000_000
	const target = "https://speed.cloudflare.com/__down?bytes=3000000"
	var got int64
	for i := 0; ; i++ {
		if got, err = proxiedGet(socks, target); err == nil && got == size {
			break
		}
		if i == 10 {
			t.Fatalf("no traffic through the engine: %d bytes, %v", got, err)
		}
		time.Sleep(2 * time.Second)
	}
	if n, err := proxiedGet(httpProxy, target); err != nil || n != size {
		t.Fatalf("HTTP proxy inbound: %d bytes, %v", n, err)
	}
	st := e.Stats()
	t.Logf("downloaded 2 x %d bytes through the engine; engine stats %+v", size, *st)
	if st.Downlink < 2*size {
		t.Fatalf("engine downlink counter %d < %d", st.Downlink, 2*size)
	}
	ms, err := e.CheckHealth("https://www.google.com/generate_204", 15000)
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	t.Logf("health check through the tunnel: %d ms", ms)

	// The node's usage counter for this device grows.
	usage := func() uint64 {
		var rows []struct {
			DeviceName string `json:"device_name"`
			Up, Down   uint64
		}
		out := kvn("", "usage", "--json")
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
	deadline := time.Now().Add(60 * time.Second)
	for {
		u := usage()
		if u >= 2*size {
			t.Logf("node usage for the device: %d bytes", u)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node usage did not reach %d: %d", 2*size, u)
		}
		time.Sleep(5 * time.Second)
	}

	// Pausing the client cuts access; the engine itself keeps running and
	// reports the failure through health checks.
	kvn("", "client", "pause", "alice")
	paused := time.Now()
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, err := proxiedGet(socks, "https://www.google.com/generate_204"); err != nil {
			t.Logf("access cut %s after pause: %v", time.Since(paused).Round(100*time.Millisecond), err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still access 30s after pause")
		}
		time.Sleep(2 * time.Second)
	}
	if _, err := e.CheckHealth("https://www.google.com/generate_204", 10000); err == nil {
		t.Fatal("health check passes while paused")
	} else {
		t.Logf("health while paused: %v", err)
	}
	if e.State() != StateRunning {
		t.Fatalf("engine state %d while paused", e.State())
	}

	// Resume restores access without restarting the engine.
	kvn("", "client", "resume", "alice")
	deadline = time.Now().Add(30 * time.Second)
	for {
		if _, err := proxiedGet(socks, "https://www.google.com/generate_204"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no access 30s after resume")
		}
		time.Sleep(2 * time.Second)
	}
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	states, _ := rec.snapshot()
	t.Logf("engine states: %v", states)
}
