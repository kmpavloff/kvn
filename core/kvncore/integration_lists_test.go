//go:build integration

package kvncore

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Lists by URL are downloaded through the tunnel (docs/M5.md, 6.2 and
// 14): the source is a container in a Docker network that only the node
// reaches (this machine has no route to it, and its name resolves only on
// the node). Through a temporary tunnel while the VPN is off, then through
// the running engine. GitHub is blocked in the containers, so the source
// is local, with a CA of the test's own that the client core trusts.
//
//	go test -tags integration -run TestIntegrationCoreListDownload -v -timeout 30m ./kvncore
func TestIntegrationCoreListDownload(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	agentDir, xrayDir := itAgents(t)
	// 192.0.0.192/26 (IETF protocol assignments): not a private range, so
	// the node's xray lets connections there through, as to the Internet.
	const subnet, sourceIP, host = "192.0.0.192/26", "192.0.0.200", "lists.kvn-it.test"
	network := "kvn-it-lists-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", "--subnet", subnet, network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	v := itStartVPSOn(t, network)
	image := strings.TrimSpace(itMustSh(t, "", "docker", "inspect", "-f", "{{.Config.Image}}", v.container))

	// The source: python3's HTTPS server (the VPS image has it) with a
	// certificate of the test's CA.
	roots, cert := testCertificate(host)
	dir := t.TempDir()
	x509Cert, _ := x509.ParseCertificate(cert.Certificate[0])
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "c.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x509Cert.Raw}), 0o644)
	os.WriteFile(filepath.Join(dir, "k.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o644)
	os.WriteFile(filepath.Join(dir, "list.txt"), []byte("# blocked\nblocked-one.kvn-test.org\nblocked-two.kvn-test.org\n2.56.20.0/24\n"), 0o644)
	source := "kvn-it-lists-src-" + itRandHex(4)
	itMustSh(t, "", "docker", "create", "--name", source, "--network", network, "--ip", sourceIP, "--entrypoint", "python3", image, "-c", `
import http.server, ssl, os
os.chdir("/srv")
s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("/tls/c.pem", "/tls/k.pem")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()`)
	t.Cleanup(func() { itSh("", "docker", "rm", "-f", source) })
	itMustSh(t, "", "docker", "cp", dir+"/.", source+":/tls/")
	itMustSh(t, "", "docker", "cp", filepath.Join(dir, "list.txt"), source+":/srv/list.txt")
	itMustSh(t, "", "docker", "start", source)
	// The name resolves only on the node.
	itMustSh(t, "", "docker", "exec", v.container, "sh", "-c", fmt.Sprintf("echo '%s %s' >> /etc/hosts", sourceIP, host))
	// From here the source is out of reach (the check would prove nothing
	// otherwise).
	direct := &http.Client{Timeout: 5 * time.Second}
	if _, err := direct.Get("https://" + sourceIP + "/list.txt"); err == nil {
		t.Fatal("this machine reaches the source directly")
	}

	// The admin app and the node.
	password := itRandHex(16)
	itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
	itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "admin"), AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "lists-it"}, nil)
	_, end := a.runOp("server.add", map[string]any{"host": "127.0.0.1", "port": v.sshPort, "name": "vps1",
		"vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
	if o := decodeEnd(t, end); o.Error != nil {
		t.Fatalf("server.add: %s: %s", o.Error.Code, o.Error.Message)
	}
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		Invite struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

	// The client app trusts the source's CA (the only test seam).
	brec := newRecorder(t)
	bcfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "client")})
	bcore, err := Open(string(bcfg), newKey(), brec)
	if err != nil {
		t.Fatal(err)
	}
	b := &testCore{Core: bcore, t: t, rec: brec}
	t.Cleanup(bcore.Close)
	bcore.accesses.SetListRoots(roots)
	b.must("profile.accept", map[string]any{"link": dev.Invite.Link}, nil)

	type listState struct {
		ID          string `json:"id"`
		Domains     int    `json:"domains"`
		CIDRs       int    `json:"cidrs"`
		Active      bool   `json:"active"`
		Error       string `json:"error"`
		UpdateError *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"update_error"`
	}
	var r struct {
		Device struct {
			Lists []listState `json:"lists"`
		} `json:"device"`
	}
	get := func() listState {
		r.Device.Lists = nil
		b.must("routing.get", nil, &r)
		return r.Device.Lists[0]
	}
	// VPN off: the first download goes through a temporary tunnel.
	b.rec.clear()
	b.must("routing.set", map[string]any{"mode": "only", "lists": []map[string]any{
		{"id": "blocked", "url": "https://" + host + "/list.txt", "action": "proxy", "enabled": true}}}, nil)
	b.rec.wait(90*time.Second, func(e event) bool { return e.Type == "routing.updated" })
	if l := get(); !l.Active || l.Domains != 2 || l.CIDRs != 1 {
		t.Fatalf("after the download through a temporary tunnel: %+v (update error %+v)", l, l.UpdateError)
	}
	t.Log("downloaded through a temporary tunnel")

	// VPN on: through the running engine (forced into the proxy outbound,
	// although the list itself says "through the VPN" and the default is
	// direct).
	itMustSh(t, "", "docker", "exec", source, "sh", "-c", "printf 'blocked-three.kvn-test.org\\n' >> /srv/list.txt")
	b.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": fmt.Sprintf("127.0.0.1:%d", itFreePort(t)), "stats_interval_sec": -1}, nil)
	defer b.Call("vpn.stop", "")
	_, end = b.runOp("routing.update", map[string]any{"force": true}, 2*time.Minute)
	o := decodeEnd(t, end)
	if o.Error != nil || !strings.Contains(string(o.Result), `"updated":true`) {
		t.Fatalf("routing.update through the running engine: %s %+v", o.Result, o.Error)
	}
	if l := get(); !l.Active || l.Domains != 3 {
		t.Fatalf("after the update through the running engine: %+v", l)
	}
	t.Log("updated through the running engine")
}
