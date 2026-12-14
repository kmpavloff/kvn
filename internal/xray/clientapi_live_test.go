package xray

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/vless"
)

// TestRealXrayClientAPIRouting checks the client API routing with a real
// xray (docs/M2.md, 3.5): the enrollment user reaches the enrollment
// listener by the service name and nothing else; a device reaches the
// device listener by the service name; nobody reaches the admin API or
// the xray API, whatever address or name they use.
func TestRealXrayClientAPIRouting(t *testing.T) {
	bin := xrayBin(t)
	dir := t.TempDir()
	dest, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	go serve(dest, func(c net.Conn) { c.(*tls.Conn).Handshake(); io.Copy(io.Discard, c) })

	// Stand-ins for the agent's listeners and some other loopback service:
	// each answers with its name.
	listener := func(name string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name) }))
		return l.Addr().String()
	}
	clientAddr, enrollAddr, adminAddr, otherAddr := listener("client"), listener("enroll"), listener("admin"), listener("other")

	const devUUID = "11111111-1111-4111-8111-111111111111"
	const enrollUUID = "22222222-2222-4222-8222-222222222222"
	apiAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	port := freePort(t)
	priv, pub, _ := vless.GenerateRealityKey()
	cfg := ServerConfig{APIAddr: apiAddr, ClientAPIAddr: clientAddr, EnrollAPIAddr: enrollAddr,
		Inbound: &Inbound{Port: port, SNI: "test.local", Dest: dest.Addr().String(), PrivateKey: priv,
			ShortIDs: []string{"0123456789abcdef"},
			Users:    []User{{Email: "d-a", UUID: devUUID}, {Email: model.EnrollmentUserID, UUID: enrollUUID}}}}
	b, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	startXray := func(name string, cfg []byte) {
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
	client := func(name, uuid string) int {
		socks := freePort(t)
		cb, _ := vless.ClientConfig(&vless.Link{UUID: uuid, Host: "127.0.0.1", Port: port, SNI: "test.local",
			PublicKey: pub, ShortID: "0123456789abcdef", Fingerprint: "chrome", Flow: vless.Flow}, socks)
		startXray(name, cb)
		return socks
	}

	// fetch sends an HTTP request with the given Host through SOCKS to
	// target (a name or an IP) and returns the answer; a block (blackhole
	// or freedom's default rule, which holds the connection open) shows as
	// an error or a timeout.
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
	svc := clientapi.ServiceHost

	startXray("server", b)
	dev := client("device", devUUID)
	enr := client("enroll", enrollUUID)
	// Wait until both clients and the server are up.
	for _, s := range []int{dev, enr} {
		for i := 0; ; i++ {
			if _, err := fetch(s, svc, 80, svc); err == nil {
				break
			}
			if i == 50 {
				t.Fatal("no connection through xray")
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	type check struct {
		name       string
		socks      int
		target     string
		port       int
		host, want string // want "" means blocked
	}
	apiPort := portOf(apiAddr)
	checks := []check{
		{"device -> service", dev, svc, 80, svc, "client"},
		{"device -> service, any port", dev, svc, 7070, svc, "client"},
		{"device -> admin API by IP", dev, "127.0.0.1", portOf(adminAddr), "x", ""},
		{"device -> enroll listener by IP", dev, "127.0.0.1", portOf(enrollAddr), "x", ""},
		{"device -> client listener by IP", dev, "127.0.0.1", portOf(clientAddr), "x", ""},
		{"device -> admin API by IP, service Host", dev, "127.0.0.1", portOf(adminAddr), svc, "client"},
		{"device -> localhost", dev, "localhost", portOf(adminAddr), "localhost", ""},
		{"device -> xray API", dev, "127.0.0.1", apiPort, "x", ""},
		{"enroll -> service", enr, svc, 80, svc, "enroll"},
		{"enroll -> admin API by IP, service Host", enr, "127.0.0.1", portOf(adminAddr), svc, "enroll"},
		{"enroll -> admin API by IP", enr, "127.0.0.1", portOf(adminAddr), "x", ""},
		{"enroll -> client listener by IP", enr, "127.0.0.1", portOf(clientAddr), "x", ""},
		{"enroll -> other loopback", enr, "127.0.0.1", portOf(otherAddr), "x", ""},
		{"enroll -> xray API", enr, "127.0.0.1", apiPort, "x", ""},
		{"enroll -> service by name, other Host", enr, svc, 80, "example.com", ""},
		{"enroll -> public name", enr, "example.com", 80, "example.com", ""},
		{"enroll -> public IP", enr, "1.1.1.1", 80, "one.one.one.one", ""},
	}
	run := func(cs []check) {
		for _, c := range cs {
			got, err := fetch(c.socks, c.target, c.port, c.host)
			switch {
			case c.want == "" && err == nil:
				t.Errorf("%s: reached %q, want blocked", c.name, got)
			case c.want != "" && (err != nil || got != c.want):
				t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
			default:
				t.Logf("%s: ok (%q, %v)", c.name, got, err)
			}
		}
	}
	run(checks)

	// "Internet" for the enrollment user: with the private-address block
	// lifted (test only), a device reaches an ordinary target and the
	// enrollment user still does not, by IP or by name.
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	routing := m["routing"].(map[string]any)
	var rules []any
	for _, r := range routing["rules"].([]any) {
		if _, ip := r.(map[string]any)["ip"]; !ip {
			rules = append(rules, r)
		}
	}
	routing["rules"] = rules
	m["outbounds"].([]any)[0].(map[string]any)["settings"] = map[string]any{
		"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}
	m["dns"] = map[string]any{"hosts": map[string]any{"site.test": "127.0.0.1"}}
	newPort := freePort(t)
	m["inbounds"].([]any)[0].(map[string]any)["port"] = newPort
	m["api"].(map[string]any)["listen"] = "127.0.0.1:" + strconv.Itoa(freePort(t))
	b2, _ := json.Marshal(m)
	startXray("server-open", b2)
	port = newPort
	dev2 := client("device2", devUUID)
	enr2 := client("enroll2", enrollUUID)
	for _, s := range []int{dev2, enr2} {
		for i := 0; ; i++ {
			if _, err := fetch(s, svc, 80, svc); err == nil {
				break
			}
			if i == 50 {
				t.Fatal("no connection through the second server")
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	run([]check{
		{"open: device -> target by IP", dev2, "127.0.0.1", portOf(otherAddr), "x", "other"},
		{"open: device -> target by name", dev2, "site.test", portOf(otherAddr), "site.test", "other"},
		{"open: enroll -> target by IP", enr2, "127.0.0.1", portOf(otherAddr), "x", ""},
		{"open: enroll -> target by name", enr2, "site.test", portOf(otherAddr), "site.test", ""},
		{"open: enroll -> service", enr2, svc, 80, svc, "enroll"},
	})
}
