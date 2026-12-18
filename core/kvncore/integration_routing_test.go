//go:build integration

package kvncore

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// itPreRoutingRef is the commit of step M5.3: its agent stores and
// forwards the routing record but does not hand it to devices.
const itPreRoutingRef = "8209aef"

// The network's routing rules end to end (docs/M5.md, 4 and 14), in a
// mixed cluster: vps1 runs this agent, vps2 the agent of M5.3 (built from
// git). The admin core sets the rules; both servers take the record (the
// old one as a kind it does not know), only vps1 announces "routing" and
// hands it to devices. The client core gets nothing from vps2, the rules
// from vps1, and keeps them when vps2 answers again; routing.check names
// the network's list, and traffic follows it: a site the network sends
// direct is reachable only through the node (its name resolves only
// there), so with the network's rules it fails, and with the person's
// "everything through the VPN" it loads. The network's list by URL is
// downloaded through the tunnel from a source only the nodes reach.
// Clearing the rules takes them away.
//
//	go test -tags integration -run TestIntegrationCoreNetworkRouting -v -timeout 40m ./kvncore
//
// Env: KVN_IT_PRE_ROUTING_REF  git revision of the older agent (default:
// the M5.3 commit).
func TestIntegrationCoreNetworkRouting(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	agentDir, xrayDir := itAgents(t)
	oldDir := t.TempDir()
	ref := os.Getenv("KVN_IT_PRE_ROUTING_REF")
	if ref == "" {
		ref = itPreRoutingRef
	}
	itBuildAgentAt(t, oldDir, ref)

	// 192.0.0.192/26: not a private range, so the nodes' xray lets
	// connections there through, as to the Internet; this machine has no
	// route to it, and the source's name resolves only on the nodes. The
	// name is not under a special-use zone (devices drop those from
	// lists).
	const subnet, sourceIP, host = "192.0.0.192/26", "192.0.0.200", "src.kvn-it-routing.zz"
	network := "kvn-it-routing-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", "--subnet", subnet, network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network)}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager", "-o", "short-precise", "-n", "80")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})
	image := strings.TrimSpace(itMustSh(t, "", "docker", "inspect", "-f", "{{.Config.Image}}", vps[0].container))

	// The source: an HTTPS file server with a certificate of the test's CA.
	roots, cert := testCertificate(host)
	dir := t.TempDir()
	x509Cert, _ := x509.ParseCertificate(cert.Certificate[0])
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "c.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x509Cert.Raw}), 0o644)
	os.WriteFile(filepath.Join(dir, "k.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o644)
	os.WriteFile(filepath.Join(dir, "list.txt"), []byte("# blocked\nblocked-one.kvn-it-routing.zz\n2.56.20.0/24\n"), 0o644)
	source := "kvn-it-routing-src-" + itRandHex(4)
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
	for _, v := range vps {
		itMustSh(t, "", "docker", "exec", v.container, "sh", "-c", fmt.Sprintf("echo '%s %s' >> /etc/hosts", sourceIP, host))
	}

	// The admin app, two servers, a device.
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "admin"), AgentDir: agentDir, XrayDir: xrayDir})
	core, err := Open(string(cfg), newKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	a := &testCore{Core: core, t: t, rec: rec}
	t.Cleanup(core.Close)
	a.must("cluster.create", map[string]any{"name": "routing-it"}, nil)
	names := []string{"vps1", "vps2"}
	for i, v := range vps {
		password := itRandHex(16)
		itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		_, end := a.runOp("server.add", map[string]any{"host": "127.0.0.1", "port": v.sshPort, "name": names[i],
			"vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
		if o := decodeEnd(t, end); o.Error != nil {
			t.Fatalf("server.add %s: %s: %s", names[i], o.Error.Code, o.Error.Message)
		}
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
	// vps2 gets the agent of M5.3 (its unit file is the same).
	old := vps[1]
	itMustSh(t, "", "docker", "cp", filepath.Join(oldDir, "kvn-agent"), old.container+":/usr/local/lib/kvn/kvn-agent.old")
	itMustSh(t, "", "docker", "exec", old.container, "sh", "-c",
		"mv /usr/local/lib/kvn/kvn-agent.old /usr/local/lib/kvn/kvn-agent && systemctl restart kvn-agent")
	itEventually(t, 2*time.Minute, "two nodes in sync, vps2 on the agent of M5.3", func() bool {
		h1, h2 := itHealth(vps[0]), itHealth(old)
		return h1 != nil && h2 != nil && h1.Info.Has(agentapi.FeatureRouting) && !h2.Info.Has(agentapi.FeatureRouting) &&
			h2.Info.Has(agentapi.FeatureAdminVLESS) && itInSync(vps[0], 1) && itInSync(old, 1)
	})
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	var dev struct {
		Invite struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true}, &dev)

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

	// The admin sets the rules: both servers take them, vps2 does not hand
	// them out.
	var set clusterRoutingResult
	env, _ := a.call("cluster.routing_set", map[string]any{"mode": "except", "lists": []map[string]any{
		{"id": "sites-direct", "name": "Сайты напрямую", "action": "direct", "entries": []string{host}},
		{"name": "Blocked", "action": "proxy", "url": "https://" + host + "/list.txt"},
	}})
	if env.Error != nil {
		t.Fatalf("cluster.routing_set: %+v", env.Error)
	}
	json.Unmarshal(env.Result, &set)
	t.Logf("cluster.routing_set:\n%s", indentLines(strings.Join(env.Log, "\n")))
	if set.Delivery == nil || set.Delivery.Delivered != 2 || set.Delivery.Servers != 2 {
		t.Fatalf("delivery: %+v", set.Delivery)
	}
	support := map[string]string{}
	for _, s := range set.Servers {
		support[s.Name] = fmt.Sprint(s.Routing != nil && *s.Routing)
	}
	if support["vps1"] != "true" || support["vps2"] != "false" {
		t.Fatalf("servers: %+v", set.Servers)
	}
	for _, v := range vps {
		recs := itAgentRecords(t, v)
		if r, ok := recs[model.KindRouting]; !ok || r.Deleted {
			t.Fatalf("%s lacks the routing record", v.container)
		}
	}
	itEventually(t, time.Minute, "nodes in sync with the rules", func() bool { return itInSync(vps[0], 1) && itInSync(old, 1) })

	var g netRoutingResult
	refreshFrom := func(name string) {
		t.Helper()
		b.must("profile.refresh", map[string]any{"server": "vless:" + nodeID[name]}, nil)
		g = netRoutingResult{}
		b.must("routing.get", nil, &g)
	}
	refreshFrom("vps2")
	if g.Network != nil || g.ModeEffective != "all" {
		t.Fatalf("rules from the old agent: %+v", g)
	}
	refreshFrom("vps1")
	if g.Network == nil || g.Network.Mode != "except" || g.ModeEffective != "except" || len(g.Network.Lists) != 2 {
		t.Fatalf("rules from vps1: %+v", g)
	}
	refreshFrom("vps2")
	if g.Network == nil || g.ModeEffective != "except" {
		t.Fatalf("rules lost after the old agent answered: %+v", g)
	}
	var chk struct {
		Action string `json:"action"`
		Via    string `json:"via"`
		List   string `json:"list"`
		Name   string `json:"name"`
	}
	b.must("routing.check", map[string]any{"query": "https://" + host + "/list.txt"}, &chk)
	if chk.Action != "direct" || chk.Via != "network_list" || chk.List != "sites-direct" || chk.Name != "Сайты напрямую" {
		t.Fatalf("routing.check: %+v", chk)
	}

	// Traffic follows the rules. The engine starts with the server that
	// served last: vps1, which hands the rules out (through vps2 a later
	// change would not arrive).
	refreshFrom("vps1")
	socks := fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	b.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": socks, "stats_interval_sec": -1}, nil)
	defer b.Call("vpn.stop", "")
	proxyURL, _ := url.Parse("socks5://" + socks)
	get := func() error {
		c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{RootCAs: roots}}}
		resp, err := c.Get("https://" + host + "/list.txt")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "blocked-one") {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	// The engine restarts in place on a rules change: a moment later the
	// new rules decide.
	loads := func(what string) {
		t.Helper()
		itEventually(t, 30*time.Second, what, func() bool { return get() == nil })
	}
	fails := func(what string) {
		t.Helper()
		time.Sleep(time.Second)
		for range 3 {
			if err := get(); err == nil {
				t.Fatalf("%s: the site loaded through the node", what)
			} else {
				t.Logf("%s: %v", what, err)
			}
		}
	}
	fails("the network's rule (direct)")
	b.must("routing.set", map[string]any{"mode": "all"}, nil)
	loads("everything through the VPN (the person's choice)")
	b.must("routing.set", map[string]any{"mode": "network"}, nil)
	fails("back to the network's mode")

	// The network's list by URL: downloaded in the background when the
	// rules came (a temporary tunnel), checked again through the running
	// engine (not modified since).
	_, end := b.runOp("routing.update", map[string]any{"force": true}, 2*time.Minute)
	if o := decodeEnd(t, end); o.Error != nil || !strings.Contains(string(o.Result), `{"id":"network:url-1","updated":`) ||
		strings.Contains(string(o.Result), `"error"`) {
		t.Fatalf("routing.update: %s %+v", o.Result, o.Error)
	}
	b.must("routing.check", map[string]any{"query": "blocked-one.kvn-it-routing.zz"}, &chk)
	if chk.Action != "proxy" || chk.Via != "network_list" || chk.List != "url-1" {
		t.Fatalf("routing.check after the download: %+v", chk)
	}

	// The admin changes the mode: a refresh through the running engine
	// brings it, the engine restarts without vpn.state.
	a.must("cluster.routing_set", map[string]any{"mode": "all"}, nil)
	b.rec.clear()
	b.must("profile.refresh", nil, nil)
	b.rec.wait(10*time.Second, func(e event) bool {
		return e.Type == "routing.changed" && strings.Contains(string(e.Data), `"source":"network"`)
	})
	loads("the network's mode is all now")
	for _, e := range b.rec.all() {
		if e.Type == "vpn.state" || e.Type == "vpn.server" {
			t.Fatalf("event %s %s after the network's rules changed", e.Type, e.Data)
		}
	}

	// Cleared.
	a.must("cluster.routing_set", map[string]any{"clear": true}, nil)
	b.must("profile.refresh", nil, nil)
	g = netRoutingResult{}
	b.must("routing.get", nil, &g)
	if g.Network != nil {
		t.Fatalf("after clear: %+v", g.Network)
	}
	for _, v := range vps {
		if r := itAgentRecords(t, v)[model.KindRouting]; !r.Deleted {
			t.Fatalf("%s: the tombstone did not arrive", v.container)
		}
	}
}

// itAgentRecords returns the records the agent on v holds, by kind (the
// one of each kind it lists last): POST /v1/sync with an empty digest.
func itAgentRecords(t *testing.T, v *itVPS) map[string]state.Record {
	t.Helper()
	script := `exec 3<>/dev/tcp/127.0.0.1/7070 && printf 'POST /v1/sync HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}' >&3 && cat <&3`
	o, err := itSh("", "docker", "exec", v.container, "bash", "-c", script)
	i := strings.Index(o, "\r\n\r\n")
	if err != nil || i < 0 {
		t.Fatalf("%s: sync: %v %.200s", v.container, err, o)
	}
	var resp agentapi.SyncResponse
	if err := json.Unmarshal([]byte(o[i+4:]), &resp); err != nil {
		t.Fatalf("%s: sync: %v", v.container, err)
	}
	out := map[string]state.Record{}
	for _, r := range resp.Missing {
		out[r.Kind] = r
	}
	return out
}
