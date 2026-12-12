package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"kvn/internal/vless"
)

// TestRealXrayRemoveKeepsOpenConnections documents the xray behaviour the
// agent works around: removing a user through the API stops new
// connections, but an established one keeps flowing and keeps counting.
// If a future xray closes it, the agent's restart on revocation could go.
func TestRealXrayRemoveKeepsOpenConnections(t *testing.T) {
	bin := xrayBin(t)
	dir := t.TempDir()
	// Reality target: a local TLS 1.3 server.
	dest, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	go serve(dest, func(c net.Conn) { c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) })
	// Endless slow stream: 1 KiB every 20 ms.
	slow, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	go serve(slow, func(c net.Conn) {
		buf := make([]byte, 1024)
		for {
			if _, err := c.Write(buf); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	apiAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	port := freePort(t)
	priv, pub, _ := vless.GenerateRealityKey()
	const uuid = "11111111-1111-4111-8111-111111111111"
	b, err := Render(ServerConfig{APIAddr: apiAddr, Inbound: &Inbound{Port: port, SNI: "test.local",
		Dest: dest.Addr().String(), PrivateKey: priv, ShortIDs: []string{"0123456789abcdef"},
		Users: []User{{Email: "d-a", UUID: uuid}}}})
	if err != nil {
		t.Fatal(err)
	}
	// The stream target is on loopback, which the production config
	// blocks; allow it for this test only.
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["routing"] = map[string]any{"rules": []any{}}
	m["outbounds"].([]any)[0].(map[string]any)["settings"] = map[string]any{
		"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}
	b, _ = json.Marshal(m)
	srvCfg := filepath.Join(dir, "server.json")
	os.WriteFile(srvCfg, b, 0o600)
	srv := exec.Command(bin, "run", "-c", srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()

	socks := freePort(t)
	cb, _ := vless.ClientConfig(&vless.Link{UUID: uuid, Host: "127.0.0.1", Port: port, SNI: "test.local",
		PublicKey: pub, ShortID: "0123456789abcdef", Fingerprint: "chrome", Flow: vless.Flow}, socks)
	cliCfg := filepath.Join(dir, "client.json")
	os.WriteFile(cliCfg, cb, 0o600)
	cli := exec.Command(bin, "run", "-c", cliCfg)
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cli.Process.Kill(); cli.Wait() }()

	var conn net.Conn
	for i := 0; ; i++ {
		if conn, err = socksDial("127.0.0.1:"+strconv.Itoa(socks), slow.Addr().String()); err == nil {
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err = io.ReadFull(conn, make([]byte, 1)); err == nil {
				break
			}
			conn.Close()
		}
		if i == 50 {
			t.Fatalf("no stream through xray: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer conn.Close()
	var got atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := conn.Read(buf)
			got.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	api := &CLI{Bin: bin, Server: apiAddr, TmpDir: dir, Timeout: 3 * time.Second}
	ctx := context.Background()
	time.Sleep(time.Second)
	if err := api.RemoveUsers(ctx, []string{"d-a"}); err != nil {
		t.Fatal(err)
	}
	before, _ := api.UserStats(ctx)
	n0 := got.Load()
	time.Sleep(2 * time.Second)
	after, _ := api.UserStats(ctx)
	n1 := got.Load()
	t.Logf("after removal: stream +%d bytes, counter %d -> %d", n1-n0, before["d-a"].Down, after["d-a"].Down)
	if n1-n0 < 10000 {
		t.Fatalf("stream stopped after rmu (+%d bytes): xray now closes removed users' connections", n1-n0)
	}
	if after["d-a"].Down <= before["d-a"].Down {
		t.Fatal("removed user's counter stopped growing")
	}
	// New connections are refused.
	if c, err := socksDial("127.0.0.1:"+strconv.Itoa(socks), slow.Addr().String()); err == nil {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
			t.Fatal("new connection of a removed user works")
		}
		c.Close()
	}
}

func serve(l net.Listener, h func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() { defer c.Close(); h(c) }()
	}
}

func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test.local"},
		DNSNames: []string{"test.local"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS13}
}

// socksDial opens a TCP connection to an IPv4 target through a SOCKS5 proxy.
func socksDial(proxyAddr, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	host, ps, _ := net.SplitHostPort(target)
	p, _ := strconv.Atoi(ps)
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, net.ParseIP(host).To4()...)
	req = append(req, byte(p>>8), byte(p))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		c.Close()
		return nil, err
	}
	if resp[1] != 0 || resp[3] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5: connect failed (status %d)", resp[3])
	}
	return c, nil
}

// TestRealXrayDualStackFallback: a destination with an IPv6 address that
// cannot be reached and a working IPv4 one must always connect. With
// "UseIP" alone xray picked one address at random and a share of
// connections failed on nodes without IPv6 (seen in the Docker
// integration test as an EOF). IPv6 is forced first here so every
// connection exercises the fallback.
func TestRealXrayDualStackFallback(t *testing.T) {
	bin := xrayBin(t)
	dir := t.TempDir()
	dest, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	go serve(dest, func(c net.Conn) { c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) })
	// The target listens on IPv4 loopback only; [::1] on that port refuses.
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go serve(target, func(c net.Conn) { c.Write([]byte("hello")) })
	tport := target.Addr().(*net.TCPAddr).Port

	apiAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	port := freePort(t)
	priv, pub, _ := vless.GenerateRealityKey()
	const uuid = "11111111-1111-4111-8111-111111111111"
	b, err := Render(ServerConfig{APIAddr: apiAddr, Inbound: &Inbound{Port: port, SNI: "test.local",
		Dest: dest.Addr().String(), PrivateKey: priv, ShortIDs: []string{"0123456789abcdef"},
		Users: []User{{Email: "d-a", UUID: uuid}}}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	// Test-only changes: loopback targets allowed, a dual-stack name,
	// IPv6 tried first. The rendered sockopt is otherwise kept as is.
	m["routing"] = map[string]any{"rules": []any{}}
	// Several IPv6 entries make a random pick land on IPv6 almost always.
	m["dns"] = map[string]any{"hosts": map[string]any{"dual.test": []string{"::1", "::1", "::1", "::1", "::1", "::1", "::1", "127.0.0.1"}}}
	direct := m["outbounds"].([]any)[0].(map[string]any)
	direct["settings"] = map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8", "::1/128"}}}}
	he, ok := direct["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["happyEyeballs"].(map[string]any)
	if !ok {
		t.Fatal("rendered config has no happyEyeballs")
	}
	he["prioritizeIPv6"] = true
	b, _ = json.Marshal(m)
	srvCfg := filepath.Join(dir, "server.json")
	os.WriteFile(srvCfg, b, 0o600)
	srv := exec.Command(bin, "run", "-c", srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()

	socks := freePort(t)
	cb, _ := vless.ClientConfig(&vless.Link{UUID: uuid, Host: "127.0.0.1", Port: port, SNI: "test.local",
		PublicKey: pub, ShortID: "0123456789abcdef", Fingerprint: "chrome", Flow: vless.Flow}, socks)
	cliCfg := filepath.Join(dir, "client.json")
	os.WriteFile(cliCfg, cb, 0o600)
	cli := exec.Command(bin, "run", "-c", cliCfg)
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cli.Process.Kill(); cli.Wait() }()

	get := func() error {
		c, err := socksDialHost("127.0.0.1:"+strconv.Itoa(socks), "dual.test", tport)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != "hello" {
			return fmt.Errorf("got %q", buf)
		}
		return nil
	}
	for i := 0; ; i++ { // wait for both xrays
		if get() == nil {
			break
		}
		if i == 50 {
			t.Fatal("no connection through xray")
		}
		time.Sleep(200 * time.Millisecond)
	}
	for i := range 20 {
		if err := get(); err != nil {
			t.Fatalf("connection %d to a dual-stack name failed: %v", i, err)
		}
	}
}

// socksDialHost connects to host:port (a domain name) through SOCKS5.
func socksDialHost(proxyAddr, host string, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		c.Close()
		return nil, err
	}
	if resp[1] != 0 || resp[3] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5: connect failed (status %d)", resp[3])
	}
	return c, nil
}
