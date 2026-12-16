package xray

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/vless"
)

// TestRealXrayPeerRouting checks the node-to-node channel with a real xray
// (docs/M3.md, 3.2) on three "nodes" A, B and C:
//
//   - A's peer-out proxy reaches B's and C's peer listeners by their
//     service names, each through its own outbound, and nothing else: not
//     an unknown neighbour, not the client API, not A's or anybody's
//     loopback services, not the Internet;
//   - the peer user reaches only the peer listener of the node it connects
//     to: not the client API, not the enrollment listener, not loopback,
//     not the Internet;
//   - a device reaches neither the peer listener nor the peer-out proxy;
//   - the admin listener inside VLESS (docs/M3.md, 7.7): the peer user,
//     whose credential the admin calls in with, reaches it by the admin
//     service name, and nothing else on the node through it; a device, the
//     enrollment user and the peer-out proxy reach it neither by the name
//     (whatever the address it is put on) nor by its address.
func TestRealXrayPeerRouting(t *testing.T) {
	bin := xrayBin(t)
	dir := t.TempDir()
	dest, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	go serve(dest, func(c net.Conn) { c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) })

	listener := func(name string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, name+" "+r.Host+r.URL.Path+" "+r.Header.Get(peerapi.HeaderAuth))
		}))
		return l.Addr().String()
	}
	adminAddr := listener("admin")
	const (
		devUUID    = "11111111-1111-4111-8111-111111111111"
		enrollUUID = "22222222-2222-4222-8222-222222222222"
		peerUUID   = "33333333-3333-4333-8333-333333333333"
		sid        = "0123456789abcdef"
	)
	type node struct {
		id, pub      string
		port         int
		cfg          ServerConfig
		proxy        string
		client, peer string // listener addresses
		admin        string // the admin listener inside VLESS
	}
	mk := func(name, id string) *node {
		priv, pub, _ := vless.GenerateRealityKey()
		n := &node{id: id, pub: pub, port: freePort(t), client: listener("client-" + name), peer: listener("peer-" + name),
			admin: listener("vadmin-" + name)}
		n.proxy = "127.0.0.1:" + strconv.Itoa(freePort(t))
		n.cfg = ServerConfig{APIAddr: "127.0.0.1:" + strconv.Itoa(freePort(t)),
			ClientAPIAddr: n.client, EnrollAPIAddr: listener("enroll-" + name), PeerAPIAddr: n.peer, PeerProxyAddr: n.proxy,
			AdminVLESSAddr: n.admin,
			Inbound: &Inbound{Port: n.port, SNI: "test.local", Dest: dest.Addr().String(), PrivateKey: priv,
				ShortIDs: []string{sid},
				Users: []User{{Email: "d-a", UUID: devUUID}, {Email: model.EnrollmentUserID, UUID: enrollUUID},
					{Email: model.PeerUserID, UUID: peerUUID}}}}
		return n
	}
	a, b, c := mk("a", "aaaaaaaaaaaaaaaa"), mk("b", "bbbbbbbbbbbbbbbb"), mk("c", "cccccccccccccccc")
	peerOf := func(n *node) Peer {
		return Peer{NodeID: n.id, Address: "127.0.0.1", Port: n.port, SNI: "test.local", PublicKey: n.pub, ShortID: sid, UUID: peerUUID}
	}
	a.cfg.Peers = []Peer{peerOf(b), peerOf(c)}
	b.cfg.Peers = []Peer{peerOf(a), peerOf(c)}
	c.cfg.Peers = []Peer{peerOf(a), peerOf(b)}

	start := func(name string, cfg []byte) {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "run", "-test", "-c", p).CombinedOutput(); err != nil {
			t.Fatalf("xray rejects %s: %v\n%s", name, err, out)
		} else if strings.Contains(strings.ToLower(string(out)), "deprecated") {
			t.Fatalf("xray warns about a deprecated setting:\n%s", out)
		}
		cmd := exec.Command(bin, "run", "-c", p)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	for _, n := range []*node{a, b, c} {
		cfg, err := Render(n.cfg)
		if err != nil {
			t.Fatal(err)
		}
		start("server-"+n.id[:1], cfg)
	}
	client := func(name, uuid string, to *node) int {
		socks := freePort(t)
		cb, _ := vless.ClientConfig(&vless.Link{UUID: uuid, Host: "127.0.0.1", Port: to.port, SNI: "test.local",
			PublicKey: to.pub, ShortID: sid, Fingerprint: "chrome", Flow: vless.Flow}, socks)
		start(name, cb)
		return socks
	}
	peerB := client("peer-to-b", peerUUID, b)
	devA := client("device-to-a", devUUID, a)
	enrollA := client("enroll-to-a", enrollUUID, a)

	// Through A's peer-out proxy, as the agent calls (plain HTTP to the
	// proxy, absolute URL).
	viaProxy := func(target string) (string, error) {
		pu, _ := url.Parse("http://" + a.proxy)
		hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
		req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader("{}"))
		req.Header.Set(peerapi.HeaderAuth, "signed")
		resp, err := hc.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("status %s: %s", resp.Status, body)
		}
		return string(body), err
	}
	// CONNECT through the proxy, then a raw request (Host: target).
	var viaConnectHost func(target string, port int, host string) (string, error)
	viaConnect := func(target string, port int) (string, error) { return viaConnectHost(target, port, target) }
	viaConnectHost = func(target string, port int, host string) (string, error) {
		conn, err := net.DialTimeout("tcp", a.proxy, 3*time.Second)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		hp := net.JoinHostPort(target, strconv.Itoa(port))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hp, hp)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return "", err
		}
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("connect: %s", resp.Status)
		}
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		r2, err := http.ReadResponse(br, nil)
		if err != nil {
			return "", err
		}
		defer r2.Body.Close()
		body, err := io.ReadAll(r2.Body)
		return string(body), err
	}
	fetch := func(socks int, target string, tport int, host string) (string, error) {
		var c net.Conn
		var err error
		if net.ParseIP(target) != nil {
			c, err = socksDial("127.0.0.1:"+strconv.Itoa(socks), net.JoinHostPort(target, strconv.Itoa(tport)))
		} else {
			c, err = socksDialHost("127.0.0.1:"+strconv.Itoa(socks), target, tport)
		}
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	portOf := func(addr string) int { _, p, _ := net.SplitHostPort(addr); n, _ := strconv.Atoi(p); return n }

	hostB, hostC := peerapi.Host(b.id), peerapi.Host(c.id)
	const adminHost = agentapi.AdminServiceHost
	// Wait for everything to come up.
	for i := 0; ; i++ {
		_, e1 := viaProxy("http://" + hostB + peerapi.PathSync)
		_, e2 := fetch(peerB, hostB, 80, hostB)
		_, e3 := fetch(devA, clientapi.ServiceHost, 80, clientapi.ServiceHost)
		if e1 == nil && e2 == nil && e3 == nil {
			break
		}
		if i == 50 {
			t.Fatalf("no connection through xray: %v / %v / %v", e1, e2, e3)
		}
		time.Sleep(200 * time.Millisecond)
	}

	type check struct {
		name string
		do   func() (string, error)
		want string // prefix; "" means blocked
	}
	checks := []check{
		{"proxy -> B", func() (string, error) { return viaProxy("http://" + hostB + peerapi.PathSync) }, "peer-b " + hostB + peerapi.PathSync + " signed"},
		{"proxy -> C", func() (string, error) { return viaProxy("http://" + hostC + peerapi.PathPush) }, "peer-c " + hostC + peerapi.PathPush + " signed"},
		{"proxy CONNECT -> B", func() (string, error) { return viaConnect(hostB, 80) }, "peer-b"},
		{"proxy -> unknown neighbour", func() (string, error) { return viaProxy("http://dddddddddddddddd." + peerapi.Domain + "/") }, ""},
		{"proxy -> peer domain itself", func() (string, error) { return viaProxy("http://" + peerapi.Domain + "/") }, ""},
		{"proxy -> client API", func() (string, error) { return viaProxy("http://" + clientapi.ServiceHost + "/") }, ""},
		{"proxy CONNECT -> client API", func() (string, error) { return viaConnect(clientapi.ServiceHost, 80) }, ""},
		{"proxy -> admin API by IP", func() (string, error) { return viaProxy("http://" + adminAddr + "/") }, ""},
		{"proxy -> own peer listener by IP", func() (string, error) { return viaProxy("http://" + a.peer + "/") }, ""},
		{"proxy -> localhost", func() (string, error) { return viaProxy(fmt.Sprintf("http://localhost:%d/", portOf(adminAddr))) }, ""},
		{"proxy -> public name", func() (string, error) { return viaProxy("http://example.com/") }, ""},
		{"proxy -> public IP", func() (string, error) { return viaProxy("http://1.1.1.1/") }, ""},
		{"peer user -> B's peer listener", func() (string, error) { return fetch(peerB, hostB, 80, hostB) }, "peer-b"},
		{"peer user -> peer name of another node", func() (string, error) { return fetch(peerB, hostC, 80, hostC) }, "peer-b"},
		{"peer user -> client API", func() (string, error) {
			return fetch(peerB, clientapi.ServiceHost, 80, clientapi.ServiceHost)
		}, ""},
		{"peer user -> client listener by IP", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(b.client), "x") }, ""},
		{"peer user -> peer listener by IP", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(b.peer), "x") }, ""},
		{"peer user -> admin API by IP", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(adminAddr), "x") }, ""},
		{"peer user -> peer-out proxy by IP", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(b.proxy), "x") }, ""},
		{"peer user -> xray API", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(b.cfg.APIAddr), "x") }, ""},
		{"peer user -> public name", func() (string, error) { return fetch(peerB, "example.com", 80, "example.com") }, ""},
		{"peer user -> public IP", func() (string, error) { return fetch(peerB, "1.1.1.1", 80, "one.one.one.one") }, ""},
		{"device -> peer name", func() (string, error) { return fetch(devA, hostB, 80, hostB) }, ""},
		{"device -> peer listener by IP", func() (string, error) { return fetch(devA, "127.0.0.1", portOf(a.peer), "x") }, ""},
		{"device -> peer-out proxy by IP", func() (string, error) { return fetch(devA, "127.0.0.1", portOf(a.proxy), "x") }, ""},
		{"device -> client API still works", func() (string, error) {
			return fetch(devA, clientapi.ServiceHost, 80, clientapi.ServiceHost)
		}, "client-a"},

		// The admin listener inside VLESS.
		{"peer user -> admin name", func() (string, error) { return fetch(peerB, adminHost, 80, adminHost) }, "vadmin-b"},
		{"peer user -> admin name on another port", func() (string, error) { return fetch(peerB, adminHost, 7070, adminHost) }, "vadmin-b"},
		{"peer user -> admin listener by IP", func() (string, error) { return fetch(peerB, "127.0.0.1", portOf(b.admin), "x") }, ""},
		{"peer user -> admin listener by IP, admin Host", func() (string, error) {
			return fetch(peerB, "127.0.0.1", portOf(b.admin), adminHost)
		}, "vadmin-b"}, // routed by the sniffed name, to its fixed listener: the same as by name
		{"peer user -> loopback admin API, admin Host", func() (string, error) {
			return fetch(peerB, "127.0.0.1", portOf(adminAddr), adminHost)
		}, "vadmin-b"}, // never the unauthenticated admin API: the outbound goes to the admin listener only
		{"peer user, admin name -> client API Host", func() (string, error) {
			return fetch(peerB, adminHost, 80, clientapi.ServiceHost)
		}, ""},
		{"device -> admin name", func() (string, error) { return fetch(devA, adminHost, 80, adminHost) }, ""},
		{"device -> admin name, client API Host", func() (string, error) {
			return fetch(devA, adminHost, 80, clientapi.ServiceHost)
		}, "client-a"}, // the sniffed name decides: the device listener, nothing more
		{"device -> client API name, admin Host", func() (string, error) {
			return fetch(devA, clientapi.ServiceHost, 80, adminHost)
		}, ""},
		{"device -> admin listener by IP", func() (string, error) { return fetch(devA, "127.0.0.1", portOf(a.admin), "x") }, ""},
		{"device -> admin listener by IP, admin Host", func() (string, error) {
			return fetch(devA, "127.0.0.1", portOf(a.admin), adminHost)
		}, ""},
		{"enrollment user -> admin name", func() (string, error) { return fetch(enrollA, adminHost, 80, adminHost) }, ""},
		{"enrollment user -> admin listener by IP", func() (string, error) {
			return fetch(enrollA, "127.0.0.1", portOf(a.admin), adminHost)
		}, ""},
		{"enrollment user -> enrollment API still works", func() (string, error) {
			return fetch(enrollA, clientapi.ServiceHost, 80, clientapi.ServiceHost)
		}, "enroll-a"},
		{"proxy -> admin name", func() (string, error) { return viaProxy("http://" + adminHost + "/") }, ""},
		{"proxy CONNECT -> admin name", func() (string, error) { return viaConnect(adminHost, 80) }, ""},
		{"proxy -> own admin listener by IP", func() (string, error) { return viaProxy("http://" + a.admin + "/") }, ""},
		{"proxy CONNECT -> B's peer name, admin Host", func() (string, error) { return viaConnectHost(hostB, 80, adminHost) }, ""},
	}
	for _, c := range checks {
		got, err := c.do()
		switch {
		case c.want == "" && err == nil:
			t.Errorf("%s: reached %q, want blocked", c.name, got)
		case c.want != "" && (err != nil || !strings.HasPrefix(got, c.want)):
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		default:
			t.Logf("%s: ok (%q, %v)", c.name, got, err)
		}
	}
}
