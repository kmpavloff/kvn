//go:build integration

// End-to-end test of invites (docs/M2.md, M2.2): provision a systemd
// Debian container ("VPS") with the kvn CLI, create a client and a device
// with an invite, accept the invite with this package (embedded engine,
// enrollment user), carry real traffic with the device credentials, see
// the usage, pause the client (traffic stops, the status through the
// enrollment user says "paused"), resume, check that the token works only
// once and that the link alone (enrollment user) gives no Internet and no
// access to the node's admin API.
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationInvite -v -timeout 30m ./client
//
// Needs Docker and Internet (the Reality camouflage site and the traffic
// target). Fast mode as in cmd/kvn: the VPS image has the provisioner's
// packages pre-installed; the node's xray archive comes from
// $KVN_XRAY_CACHE (else the user cache dir, kvn/it-xray/<version>).
// GitHub resolves to 127.0.0.1 in the container.
//
// Env: KVN_IT_BASE  base image (default debian:12)
//
//	KVN_IT_KEEP=1  keep the container and image
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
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

	"kvn/core/engine"
	"kvn/core/profile"
	"kvn/internal/clientapi"
	"kvn/internal/provision"
	"kvn/internal/version"
	"kvn/internal/xraydist"
)

var repoRoot = func() string { p, _ := filepath.Abs("../.."); return p }()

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

var githubHosts = []string{"github.com", "api.github.com", "codeload.github.com",
	"objects.githubusercontent.com", "release-assets.githubusercontent.com", "raw.githubusercontent.com"}

// itBuild builds the CLI for this machine and the agent for the Docker
// host, and makes the node's xray archive available without a download
// from the container.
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
	if os.Getenv(xraydist.EnvOverride) == "" {
		base, _ := os.UserCacheDir()
		src := &xraydist.Source{Cache: filepath.Join(base, "kvn", "it-xray", version.Xray)}
		if _, err := src.NodeBinary(context.Background(), goarch, func(m string) { t.Log(m) }); err != nil {
			t.Fatal(err)
		}
		t.Setenv(xraydist.EnvOverride, src.Cache)
	}
	return cli, agentDir
}

type itVPS struct {
	container          string
	sshPort, vlessPort int
}

func itStartVPS(t *testing.T) *itVPS {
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
	for _, h := range githubHosts {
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

// waitAccess polls until a new connection through the proxy works (or,
// with want false, fails): access changes when the agent applies a record,
// a few seconds after the CLI returns.
func waitAccess(t *testing.T, proxy *url.URL, want bool, what string) {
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

func startProxy(t *testing.T, profileJSON string) (*engine.Engine, *url.URL) {
	t.Helper()
	e := engine.New(nil)
	opts := engine.NewOptions()
	opts.SocksListen = fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	if err := e.Start(profileJSON, opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Stop() })
	return e, &url.URL{Scheme: "socks5h", Host: opts.SocksListen}
}

func itState(t *testing.T, s string) State {
	t.Helper()
	var st State
	if err := json.Unmarshal([]byte(s), &st); err != nil {
		t.Fatalf("state %q: %v", s, err)
	}
	return st
}

func TestIntegrationInvite(t *testing.T) {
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
	kvn("", "init", "--name", "invite-it")
	start := time.Now()
	kvn(password+"\n", "server", "add", "--host", "127.0.0.1", "--port", strconv.Itoa(v.sshPort), "--name", "vps1",
		"--vless-port", strconv.Itoa(v.vlessPort), "--agent-dir", agentDir, "--password-stdin", "--skip-upgrade")
	t.Logf("provisioning took %s", time.Since(start).Round(time.Second))
	kvn("", "client", "add", "alice")
	link := strings.TrimSpace(kvn("", "device", "add", "alice", "--name", "phone", "--invite"))
	inv, err := profile.ParseInviteLink(link)
	if err != nil {
		t.Fatalf("invite link: %v", err)
	}
	t.Logf("invite link: %d chars, %d node(s), device %s", len(link), len(inv.Nodes), inv.DeviceID)

	// Accept the invite: enrollment through the enrollment user.
	dir := t.TempDir()
	c, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	out, err := c.AcceptInvite(link)
	if err != nil {
		t.Fatalf("accept invite: %v", err)
	}
	st := itState(t, out)
	t.Logf("enrolled in %s: %s", time.Since(start).Round(time.Millisecond), out)
	if st.DeviceID != inv.DeviceID || st.Status.State != clientapi.StateActive || st.ClientName != "alice" {
		t.Fatalf("state after enrollment: %s", out)
	}
	if lst := kvn("", "device", "list"); !strings.Contains(lst, "enrolled ") {
		t.Fatalf("device list does not show the enrollment:\n%s", lst)
	}

	// A second enrollment with the same token is refused.
	c2, _ := New(t.TempDir())
	if _, err := c2.AcceptInvite(link); err == nil || !strings.Contains(err.Error(), clientapi.CodeInviteUsed) {
		t.Fatalf("second enrollment with the same link: %v", err)
	}

	// Traffic with the device credentials from the verified profile.
	ep, err := c.EngineProfile()
	if err != nil {
		t.Fatal(err)
	}
	eng, proxy := startProxy(t, ep)
	const size = 2_000_000
	got, err := itGet(proxy, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), 60*time.Second)
	if err != nil || got != size {
		t.Fatalf("download through the tunnel: %d bytes, %v", got, err)
	}
	// Usage on the node (counted every 10 s) and in the refreshed profile.
	deadline := time.Now().Add(60 * time.Second)
	for {
		var rows []struct {
			DeviceID string `json:"device_id"`
			Up, Down uint64
		}
		json.Unmarshal([]byte(kvn("", "usage", "--json")), &rows)
		var total uint64
		for _, r := range rows {
			if r.DeviceID == inv.DeviceID {
				total += r.Up + r.Down
			}
		}
		if total >= size {
			t.Logf("node usage for the device: %d bytes", total)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("usage did not reach %d: %d", size, total)
		}
		time.Sleep(5 * time.Second)
	}
	out, err = c.RefreshThrough(eng)
	if err != nil {
		t.Fatalf("refresh through the working tunnel: %v", err)
	}
	if st = itState(t, out); st.Usage.DeviceDown+st.Usage.DeviceUp < size || st.Status.State != clientapi.StateActive {
		t.Fatalf("refreshed state: %s", out)
	}
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through a temporary tunnel: %v %s", err, out)
	}

	// Pause: traffic stops; the device user is gone, the status comes
	// through the enrollment user.
	kvn("", "client", "pause", "alice")
	waitAccess(t, proxy, false, "after pause")
	out, err = c.Refresh()
	if err != nil {
		t.Fatalf("refresh while paused: %v", err)
	}
	st = itState(t, out)
	if st.Status.State != clientapi.StatePaused || st.Status.Reason != clientapi.ReasonClientPaused || st.LastError == "" {
		t.Fatalf("state while paused: %s", out)
	}
	t.Logf("while paused: status %+v, device tunnel error: %s", st.Status, st.LastError)

	// Resume: traffic and the profile work again.
	kvn("", "client", "resume", "alice")
	waitAccess(t, proxy, true, "after resume")
	if out, err = c.Refresh(); err != nil || itState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh after resume: %v %s", err, out)
	}

	// The leaked link: the enrollment user has no Internet and cannot
	// reach the node's admin API.
	enrollProfile, err := profile.FromInvite(inv)
	if err != nil {
		t.Fatal(err)
	}
	pj, _ := enrollProfile.JSON()
	_, leaked := startProxy(t, string(pj))
	for _, target := range []string{"https://www.google.com/generate_204", "http://1.1.1.1/", "http://127.0.0.1:7070/v1/info",
		"http://" + clientapi.ServiceHost + "/v1/profile"} {
		if _, err := itGet(leaked, target, 10*time.Second); err == nil {
			t.Fatalf("enrollment user reached %s", target)
		} else {
			t.Logf("enrollment user -> %s: refused (%v)", target, err)
		}
	}
	// ... while the tunnel itself is up: the enrollment API answers (an
	// unsigned request is refused by the agent, not by the network).
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(leaked)}}
	resp, err := hc.Post("http://"+clientapi.ServiceHost+clientapi.PathStatus, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("enrollment API through the enrollment user: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), clientapi.CodeBadRequest) {
		t.Fatalf("enrollment API answer: %s %s", resp.Status, body)
	}

	// Nothing secret in the node's journal.
	logs, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager")
	tok := inv.Token
	for _, needle := range []string{hex.EncodeToString(tok), base64.StdEncoding.EncodeToString(tok), string(tok), inv.EnrollUUID} {
		if strings.Contains(logs, needle) {
			t.Fatal("agent log contains a secret")
		}
	}
	t.Logf("agent log (tail):\n%s", tail(logs, 12))
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
