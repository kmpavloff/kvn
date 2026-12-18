//go:build integration

// End-to-end test of second admin devices (docs/ADMINS.md, 11, step D)
// through the cores' Call, against three Docker "VPS" nodes of one cluster
// with real sshd, agents and xray (the admin channel inside VLESS is a real
// tunnel):
//
//  1. the main device A installs vps1 and vps2 and invites a co-owner; the
//     new device B (its own empty home) joins: request, grant, B's wait
//     ends inside VLESS; B's records are A's; with SSH to the nodes
//     blocked, B adds a person and a device inside VLESS, A sees them, a
//     client app enrolls with B's invite and carries traffic;
//  2. B's own SSH key is in root's authorized_keys on both nodes
//     ("kvn-admin-<id>"), the hoster's lines are untouched (one of them
//     without a final newline); B upgrades vps1 with its own key and
//     installs vps3, where both admins' lines are; A upgrades vps3;
//  3. the overwrite note: A changes a person, B pauses it, A hears of it;
//  4. a helper C joins without server login: works inside VLESS, gets
//     no_ssh_key from server.add, server.upgrade and cluster.takeover, and
//     has no line on the nodes;
//  5. A revokes C with discard and a keep choice: the kept device (and the
//     person it needs) are re-signed by the root, the rest of C's records
//     are gone on every node, C's calls end in admin_key_refused, C
//     leaves; a second co-owner D is granted (its line on all three nodes)
//     and revoked without discard: its records re-signed, its line gone
//     from every node, its calls refused;
//  6. A is lost (its home is not used any more): B takes over; all three
//     nodes move to the new root, the old kvn-cluster-* and kvn-admin-*
//     lines are gone, the hoster's lines stay, the client app follows the
//     new root and keeps its traffic; A's old home no longer reaches the
//     nodes (not_delivered or server_unreachable, docs/ADMINS.md 12.4),
//     cannot log in over SSH, leaves and joins the new network again.
//
// Not covered here (docs/ADMINS.md 11): a revocation reaching a node the
// main device cannot reach (the host reaches every node the same way).
//
// Run with: make integration, or from core/:
//
//	go test -tags integration -run TestIntegrationCoreSecondAdmin -v -timeout 60m ./kvncore
package kvncore

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// itAuthorizedKeys returns the lines of root's authorized_keys on the node.
func itAuthorizedKeys(t *testing.T, v *itVPS) []string {
	t.Helper()
	out := itMustSh(t, "", "docker", "exec", v.container, "cat", "/root/.ssh/authorized_keys")
	return strings.Split(strings.TrimRight(out, "\n"), "\n")
}

// itNodeRecords returns every record of the node's replica (POST /v1/sync
// with an empty digest on its loopback API).
func itNodeRecords(v *itVPS) ([]state.Record, error) {
	script := `exec 3<>/dev/tcp/127.0.0.1/7070 && printf 'POST /v1/sync HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}' >&3 && cat <&3`
	o, err := itSh("", "docker", "exec", v.container, "bash", "-c", script)
	if err != nil {
		return nil, fmt.Errorf("%v: %.200s", err, o)
	}
	i := strings.Index(o, "\r\n\r\n")
	if i < 0 || !strings.HasPrefix(o, "HTTP/1.0 200") && !strings.HasPrefix(o, "HTTP/1.1 200") {
		return nil, fmt.Errorf("agent answered: %.200s", o)
	}
	var resp agentapi.SyncResponse
	if err := json.Unmarshal([]byte(o[i+4:]), &resp); err != nil {
		return nil, err
	}
	return resp.Missing, nil
}

// itRecordSet describes records by kind/id: version, author, signature.
func itRecordSet(recs []state.Record) map[string]string {
	out := map[string]string{}
	for _, r := range recs {
		out[r.Kind+"/"+r.ID] = fmt.Sprintf("%d.%d %s %v %x", r.Version.Wall, r.Version.Counter, r.Author, r.Deleted, r.Sig)
	}
	return out
}

func TestIntegrationCoreSecondAdmin(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	itSleepGuard(t)
	testStart := time.Now()
	agentDir, xrayDir := itAgents(t)
	network := "kvn-it-net-" + itRandHex(4)
	itMustSh(t, "", "docker", "network", "create", network)
	t.Cleanup(func() { itSh("", "docker", "network", "rm", network) })
	vps := []*itVPS{itStartVPSOn(t, network), itStartVPSOn(t, network), itStartVPSOn(t, network)}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, v := range vps {
			out, _ := itSh("", "docker", "exec", v.container, "journalctl", "-u", "kvn-agent", "--no-pager", "-o", "short-precise", "-n", "120")
			t.Logf("%s journal:\n%s", v.container, out)
		}
	})
	names := []string{"vps1", "vps2", "vps3"}

	// The hoster's keys, put in before kvn: one with options, and on vps2
	// the file does not end in a newline (as some hosters write it).
	_, hosterLine, err := sshx.GenerateKey("hoster@console")
	if err != nil {
		t.Fatal(err)
	}
	foreign := `no-port-forwarding,from="10.0.0.0/8" ` + strings.TrimSpace(string(hosterLine))
	for i, v := range vps {
		text := foreign + "\n"
		if i == 1 {
			text = foreign
		}
		itMustSh(t, text, "docker", "exec", "-i", v.container, "sh", "-c",
			"mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")
	}
	foreignStays := func(what string) {
		t.Helper()
		for i, v := range vps {
			if !slices.Contains(itAuthorizedKeys(t, v), foreign) {
				t.Fatalf("%s: the hoster's line on %s is changed or gone:\n%s", what, names[i], strings.Join(itAuthorizedKeys(t, v), "\n"))
			}
		}
	}
	// linesWith counts the lines whose comment (last field) is c.
	linesWith := func(v *itVPS, c string) int {
		n := 0
		for _, l := range itAuthorizedKeys(t, v) {
			if f := strings.Fields(l); len(f) > 0 && f[len(f)-1] == c {
				n++
			}
		}
		return n
	}
	countPrefix := func(v *itVPS, p string) int {
		n := 0
		for _, l := range itAuthorizedKeys(t, v) {
			if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[len(f)-1], p) {
				n++
			}
		}
		return n
	}

	openAdmin := func(name string) *testCore {
		t.Helper()
		dir := filepath.Join(t.TempDir(), name)
		rec := newRecorder(t)
		cfg, _ := json.Marshal(config{BaseDir: dir, AgentDir: agentDir, XrayDir: xrayDir})
		c, err := Open(string(cfg), newKey(), rec)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return &testCore{Core: c, t: t, rec: rec, dir: dir}
	}
	// logOf calls a method that must succeed and returns its log.
	logOf := func(c *testCore, method string, req any, out any) string {
		t.Helper()
		env, resp := c.call(method, req)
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
	addServer := func(c *testCore, i int) {
		t.Helper()
		v := vps[i]
		password := itRandHex(16)
		itMustSh(t, "root:"+password+"\n", "docker", "exec", "-i", v.container, "chpasswd")
		itMustSh(t, "", "docker", "exec", v.container, "passwd", "-u", "root")
		start := time.Now()
		id, end := c.runOp("server.add", map[string]any{"host": "127.0.0.1", "port": v.sshPort, "name": names[i],
			"vless_port": v.vlessPort, "password": password, "skip_upgrade": true}, 15*time.Minute)
		if o := decodeEnd(t, end); o.Error != nil {
			for _, e := range opEvents(c.rec.all(), id) {
				t.Log(e.Raw)
			}
			t.Fatalf("server.add %s: %s: %s", names[i], o.Error.Code, o.Error.Message)
		}
		t.Logf("server.add %s took %s", names[i], time.Since(start).Round(time.Second))
	}
	upgrade := func(c *testCore, who, name string) {
		t.Helper()
		start := time.Now()
		id, end := c.runOp("server.upgrade", map[string]any{"names": []string{name}}, 15*time.Minute)
		if o := decodeEnd(t, end); o.Error != nil {
			for _, e := range opEvents(c.rec.all(), id) {
				t.Log(e.Raw)
			}
			t.Fatalf("server.upgrade %s by %s: %s: %s", name, who, o.Error.Code, o.Error.Message)
		}
		t.Logf("server.upgrade %s by %s took %s", name, who, time.Since(start).Round(time.Second))
	}
	type clusterState struct {
		Initialized bool   `json:"initialized"`
		ID          string `json:"id"`
		AdminKey    string `json:"admin_key"`
		Root        bool   `json:"root"`
		Servers     int    `json:"servers"`
		Clients     int    `json:"clients"`
		SSH         bool   `json:"ssh"`
		Recovery    *struct {
			OldClusterID string   `json:"old_cluster_id"`
			Unrecovered  []string `json:"unrecovered"`
		} `json:"recovery"`
	}
	type joinInfo struct {
		ClusterID   string `json:"cluster_id"`
		Request     string `json:"request"`
		KeyID       string `json:"key_id"`
		Fingerprint string `json:"fingerprint"`
		SSH         bool   `json:"ssh"`
	}
	type grantResult struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		SSH        bool   `json:"ssh"`
		SSHServers []struct {
			Server  string `json:"server"`
			OK      bool   `json:"ok"`
			Error   string `json:"error"`
			Added   int    `json:"added"`
			Removed int    `json:"removed"`
		} `json:"ssh_servers"`
	}
	// pairAndGrant: root invites (pair), dev joins and starts its wait,
	// root checks the request and grants it. The wait goes on (joined).
	pairAndGrant := func(root, dev *testCore, pair map[string]any, name string) (joinInfo, grantResult) {
		t.Helper()
		var p struct {
			Link  string   `json:"link"`
			SSH   bool     `json:"ssh"`
			Nodes []string `json:"nodes"`
		}
		root.must("admin.pair", pair, &p)
		var rs clusterState
		root.must("cluster.state", nil, &rs)
		var li struct {
			ClusterID string `json:"cluster_id"`
			SSH       bool   `json:"ssh"`
		}
		dev.must("admin.inspect_link", map[string]any{"link": p.Link}, &li)
		if li.ClusterID != rs.ID || li.SSH != p.SSH || len(p.Nodes) == 0 {
			t.Fatalf("admin.inspect_link: %+v, pair %+v", li, p)
		}
		var ji joinInfo
		dev.must("admin.join", map[string]any{"link": p.Link, "name": name}, &ji)
		if ji.SSH != p.SSH || !strings.HasPrefix(ji.Request, "kvn://r/") {
			t.Fatalf("admin.join: %+v", ji)
		}
		dev.must("admin.join_wait", map[string]any{"operation_id": "join-" + ji.KeyID}, nil)
		dev.rec.wait(2*time.Minute, func(e event) bool {
			var d struct {
				ID   string            `json:"operation_id"`
				Join map[string]string `json:"join"`
			}
			json.Unmarshal(e.Data, &d)
			return e.Type == "operation.progress" && d.ID == "join-"+ji.KeyID && d.Join["state"] == "waiting"
		})
		var ri struct {
			Valid       bool   `json:"valid"`
			Fingerprint string `json:"fingerprint"`
			SSH         bool   `json:"ssh"`
		}
		root.must("admin.inspect_request", map[string]any{"request": ji.Request}, &ri)
		if !ri.Valid || ri.Fingerprint != ji.Fingerprint || ri.SSH != p.SSH {
			t.Fatalf("admin.inspect_request: %+v", ri)
		}
		var g grantResult
		logOf(root, "admin.grant", map[string]any{"request": ji.Request}, &g)
		if g.Key != ji.KeyID || g.SSH != p.SSH {
			t.Fatalf("admin.grant: %+v", g)
		}
		return ji, g
	}
	// joined waits for dev's join to end and returns its cluster state.
	joined := func(dev *testCore, ji joinInfo) clusterState {
		t.Helper()
		start := time.Now()
		end := dev.rec.wait(3*time.Minute, func(e event) bool {
			return opEvent("operation.done", "join-"+ji.KeyID)(e) || opEvent("operation.failed", "join-"+ji.KeyID)(e)
		})
		var done struct {
			Result clusterState `json:"result"`
		}
		json.Unmarshal(end.Data, &done)
		if end.Type != "operation.done" || !done.Result.Initialized || done.Result.Root || done.Result.AdminKey != ji.KeyID ||
			done.Result.SSH != ji.SSH {
			t.Fatalf("admin.join_wait: %s", end.Raw)
		}
		t.Logf("joined %s after the grant", time.Since(start).Round(100*time.Millisecond))
		return done.Result
	}
	replicaSet := func(c *testCore) map[string]string {
		t.Helper()
		rep, err := c.admin().Home.Replica()
		if err != nil {
			t.Fatal(err)
		}
		return itRecordSet(rep.Records())
	}
	sshLine := func(c *testCore) string {
		t.Helper()
		_, line, err := c.admin().Home.ClusterSSH()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(line))
	}
	nodesInSync := func(nodes ...*itVPS) func() bool {
		return func() bool {
			for _, v := range nodes {
				if !itInSync(v, len(nodes)-1) {
					return false
				}
			}
			return true
		}
	}
	// onEveryNode waits until cond holds for the records of every node.
	onEveryNode := func(what string, cond func(recs map[string]state.Record) bool) {
		t.Helper()
		itEventually(t, 90*time.Second, what, func() bool {
			for _, v := range vps {
				recs, err := itNodeRecords(v)
				if err != nil {
					return false
				}
				m := map[string]state.Record{}
				for _, r := range recs {
					m[r.Kind+"/"+r.ID] = r
				}
				if !cond(m) {
					return false
				}
			}
			return true
		})
	}

	// The main device A: vps1 and vps2.
	a := openAdmin("a")
	a.must("cluster.create", map[string]any{"name": "fam-it"}, nil)
	addServer(a, 0)
	addServer(a, 1)
	itWire(t, vps[:2])
	itEventually(t, 2*time.Minute, "vps1 and vps2 in sync", nodesInSync(vps[0], vps[1]))
	var as clusterState
	a.must("cluster.state", nil, &as)
	oldID := as.ID
	foreignStays("after server.add")
	for i, v := range vps[:2] {
		if n := linesWith(v, "kvn-cluster-"+oldID); n != 1 {
			t.Fatalf("%s: %d lines of the cluster key", names[i], n)
		}
	}

	// 1. The co-owner B joins.
	b := openAdmin("b")
	bj, bg := pairAndGrant(a, b, map[string]any{"name": "mac", "ssh": true, "ttl_sec": 900}, "mac")
	if len(bg.SSHServers) != 2 {
		t.Fatalf("admin.grant ssh_servers: %+v", bg.SSHServers)
	}
	for _, s := range bg.SSHServers {
		if !s.OK || s.Added != 1 || s.Removed != 0 {
			t.Fatalf("admin.grant ssh_servers: %+v", bg.SSHServers)
		}
	}
	// No SSH to the nodes from here until B's everyday work is done: the
	// rest of the join and the work go inside VLESS.
	itBlockSSH(t, vps[0], true)
	itBlockSSH(t, vps[1], true)
	bs := joined(b, bj)
	if bs.ID != oldID || bs.Servers != 2 || !bs.SSH {
		t.Fatalf("B after the join: %+v", bs)
	}
	if got, want := replicaSet(b), replicaSet(a); !maps.Equal(got, want) {
		t.Fatalf("B's records differ from A's:\nB: %v\nA: %v", got, want)
	}
	// The order of the servers in "connected: ..." is the home's list
	// (servers from server_ssh records by node ID): any order.
	viaVLESS := []string{"vps1 inside VLESS", "vps2 inside VLESS"}
	var bob struct {
		ID string `json:"id"`
	}
	contains("client.add on B", logOf(b, "client.add", map[string]any{"name": "bob"}, &bob), append(viaVLESS, "delivered to 2 of 2 servers")...)
	var dev struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	contains("device.add on B", logOf(b, "device.add", map[string]any{"client": "bob", "name": "phone", "invite": true}, &dev),
		append(viaVLESS, "delivered to 2 of 2 servers")...)
	var clients struct {
		Clients []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"clients"`
	}
	contains("client.list on A", logOf(a, "client.list", nil, &clients), viaVLESS...)
	if len(clients.Clients) != 1 || clients.Clients[0].Name != "bob" || clients.Clients[0].ID != bob.ID {
		t.Fatalf("A's client.list: %+v", clients)
	}
	var devs struct {
		Devices []deviceInfo `json:"devices"`
	}
	a.must("device.list", nil, &devs)
	if len(devs.Devices) != 1 || devs.Devices[0].ID != dev.DeviceID {
		t.Fatalf("A's device.list: %+v", devs)
	}
	if got, want := replicaSet(b), replicaSet(a); !maps.Equal(got, want) {
		t.Fatalf("B's records differ from A's after the work")
	}
	itBlockSSH(t, vps[0], false)
	itBlockSSH(t, vps[1], false)

	// The client app enrolls with B's invite and carries traffic.
	crec := newRecorder(t)
	ccfg, _ := json.Marshal(config{BaseDir: filepath.Join(t.TempDir(), "client")})
	ccore, err := Open(string(ccfg), newKey(), crec)
	if err != nil {
		t.Fatal(err)
	}
	cl := &testCore{Core: ccore, t: t, rec: crec}
	t.Cleanup(ccore.Close)
	var ps profileState
	cl.must("profile.accept", map[string]any{"link": dev.Invite.Link}, &ps)
	if ps.DeviceID != dev.DeviceID || ps.Status.State != "active" {
		t.Fatalf("profile.accept: %+v", ps)
	}
	socks := fmt.Sprintf("127.0.0.1:%d", itFreePort(t))
	var vs vpnState
	cl.must("vpn.start", map[string]any{"mode": "proxy", "socks_listen": socks, "stats_interval_sec": -1}, &vs)
	cl.must("vpn.monitor", map[string]any{"foreground": true}, nil)
	proxy := &url.URL{Scheme: "socks5h", Host: socks}
	itWaitAccess(t, proxy, true, "after vpn.start")
	const size = 2_000_000
	download := func(what string) {
		t.Helper()
		if got, err := itGet(proxy, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), 60*time.Second); err != nil || got != size {
			t.Fatalf("download %s: %d bytes, %v", what, got, err)
		}
	}
	download("with B's invite")
	refresh := func() itClientState {
		t.Helper()
		var s itClientState
		cl.must("profile.refresh", nil, &s)
		return s
	}
	if s := refresh(); s.ClusterID != oldID || s.Status.State != "active" {
		t.Fatalf("client profile: %+v", s)
	}

	// 2. B's server login: its own line on both nodes, nothing else of
	// kvn's added, the hoster's line kept.
	bLine := sshLine(b)
	if !strings.HasSuffix(bLine, " kvn-admin-"+bj.KeyID) {
		t.Fatalf("B's SSH key line: %q", bLine)
	}
	for i, v := range vps[:2] {
		keys := itAuthorizedKeys(t, v)
		if !slices.Contains(keys, bLine) || linesWith(v, "kvn-cluster-"+oldID) != 1 || countPrefix(v, "kvn-admin-") != 1 {
			t.Fatalf("%s: authorized_keys after the grant:\n%s", names[i], strings.Join(keys, "\n"))
		}
	}
	foreignStays("after the grant")
	var bServers struct {
		Servers []struct {
			Name    string `json:"name"`
			NodeID  string `json:"node_id"`
			Managed bool   `json:"managed"`
		} `json:"servers"`
	}
	b.must("server.list", nil, &bServers)
	if len(bServers.Servers) != 2 || !bServers.Servers[0].Managed || !bServers.Servers[1].Managed {
		t.Fatalf("B's server.list: %+v", bServers)
	}
	upgrade(b, "B", "vps1")
	// B installs vps3: both admins' lines are on it.
	addServer(b, 2)
	itWire(t, vps)
	itEventually(t, 2*time.Minute, "three nodes in sync", nodesInSync(vps...))
	if keys := itAuthorizedKeys(t, vps[2]); !slices.Contains(keys, bLine) || linesWith(vps[2], "kvn-cluster-"+oldID) != 1 ||
		!slices.Contains(keys, sshLine(a)) || countPrefix(vps[2], "kvn-admin-") != 1 {
		t.Fatalf("vps3: authorized_keys after B installed it:\n%s", strings.Join(keys, "\n"))
	}
	// A logs in to the server B installed (host key from server_ssh).
	upgrade(a, "A", "vps3")
	var aServers struct {
		Servers []struct {
			Name    string `json:"name"`
			Managed bool   `json:"managed"`
		} `json:"servers"`
	}
	a.must("server.list", nil, &aServers)
	if len(aServers.Servers) != 3 || !aServers.Servers[2].Managed || aServers.Servers[2].Name != "vps3" {
		t.Fatalf("A's server.list: %+v", aServers)
	}
	foreignStays("after the upgrades")

	// 3. The overwrite note: A changes carol, B pauses her.
	a.must("client.add", map[string]any{"name": "carol"}, nil)
	a.must("client.set", map[string]any{"client": "carol", "max_devices": 3}, nil)
	b.must("client.pause", map[string]any{"client": "carol"}, nil)
	contains("client.list on A after B's change", logOf(a, "client.list", nil, nil), `client carol was changed by admin "mac" after your change`)

	// 4. The helper C: inside VLESS only.
	c := openAdmin("c")
	cj, cg := pairAndGrant(a, c, map[string]any{"name": "helper", "ttl_sec": 900}, "helper")
	if cg.SSH || len(cg.SSHServers) != 0 {
		t.Fatalf("admin.grant of a helper: %+v", cg)
	}
	cs := joined(c, cj)
	if cs.SSH || cs.Servers != 3 {
		t.Fatalf("C after the join: %+v", cs)
	}
	allVLESS := []string{"vps1 inside VLESS", "vps2 inside VLESS", "vps3 inside VLESS"}
	var dave, erin struct {
		ID string `json:"id"`
	}
	contains("client.add on C", logOf(c, "client.add", map[string]any{"name": "dave"}, &dave), append(allVLESS, "delivered to 3 of 3 servers")...)
	var daveDev struct {
		DeviceID string `json:"device_id"`
	}
	logOf(c, "device.add", map[string]any{"client": "dave", "name": "dave-phone"}, &daveDev)
	logOf(c, "client.add", map[string]any{"name": "erin"}, &erin)
	c.fails("server.upgrade", map[string]any{"all": true}, "no_ssh_key")
	c.fails("server.add", map[string]any{"host": "127.0.0.1", "port": vps[0].sshPort, "password": "x"}, "no_ssh_key")
	c.fails("cluster.takeover", nil, "no_ssh_key")
	for i, v := range vps {
		if strings.Contains(strings.Join(itAuthorizedKeys(t, v), "\n"), cj.KeyID) || countPrefix(v, "kvn-admin-") != 1 {
			t.Fatalf("%s: authorized_keys with the helper:\n%s", names[i], strings.Join(itAuthorizedKeys(t, v), "\n"))
		}
	}

	// 5. C revoked with discard, keeping dave's device (and so dave).
	var plan struct {
		Items []struct {
			Ref    string   `json:"ref"`
			Group  string   `json:"group"`
			Name   string   `json:"name"`
			Keep   bool     `json:"keep"`
			Choice bool     `json:"choice"`
			Needs  []string `json:"needs"`
		} `json:"items"`
	}
	a.must("admin.revoke_plan", map[string]any{"key": cj.KeyID, "discard": true}, &plan)
	refs := map[string]string{}
	for _, it := range plan.Items {
		refs[it.Group+"/"+it.Name] = it.Ref
		if (it.Group == "people" || it.Group == "devices") && (it.Keep || !it.Choice) {
			t.Fatalf("admin.revoke_plan: %+v", it)
		}
	}
	devRef, daveRef, erinRef := refs["devices/dave-phone"], refs["people/dave"], refs["people/erin"]
	if devRef != "device/"+daveDev.DeviceID || daveRef != "client/"+dave.ID || erinRef != "client/"+erin.ID {
		t.Fatalf("admin.revoke_plan: %+v", plan)
	}
	var rv struct {
		Kept       []string `json:"kept"`
		Dropped    []string `json:"dropped"`
		SSH        bool     `json:"ssh"`
		SSHRemoved []string `json:"ssh_removed"`
		SSHPending []string `json:"ssh_pending"`
	}
	logOf(a, "admin.revoke", map[string]any{"key": cj.KeyID, "discard": true, "keep": []string{devRef}}, &rv)
	if !slices.Contains(rv.Kept, devRef) || !slices.Contains(rv.Kept, daveRef) || !slices.Contains(rv.Dropped, erinRef) || rv.SSH {
		t.Fatalf("admin.revoke of C: %+v", rv)
	}
	onEveryNode("C's records re-signed or gone on every node", func(m map[string]state.Record) bool {
		for _, r := range m {
			if string(r.Author) == cj.KeyID {
				return false
			}
		}
		_, erinThere := m[erinRef]
		g := m["admin/"+cj.KeyID]
		return m[devRef].Author == state.KeyID(oldID) && m[daveRef].Author == state.KeyID(oldID) && !m[daveRef].Deleted &&
			!erinThere && g.Deleted
	})
	a.must("client.list", nil, &clients)
	var have []string
	for _, x := range clients.Clients {
		have = append(have, x.Name)
	}
	slices.Sort(have)
	if !slices.Equal(have, []string{"bob", "carol", "dave"}) {
		t.Fatalf("A's clients after revoking C: %v", have)
	}
	msg := c.fails("client.list", nil, "admin_key_refused")
	t.Logf("C after the revocation: %s", msg)
	var left struct {
		Aside string `json:"aside"`
	}
	c.must("admin.leave", nil, &left)

	// A second co-owner D: its line on all three nodes, then revoked
	// without discard.
	d := openAdmin("d")
	dj, dg := pairAndGrant(a, d, map[string]any{"name": "laptop", "ssh": true, "ttl_sec": 900}, "laptop")
	if len(dg.SSHServers) != 3 {
		t.Fatalf("admin.grant of D: %+v", dg)
	}
	for _, s := range dg.SSHServers {
		if !s.OK || s.Added != 1 {
			t.Fatalf("admin.grant of D: %+v", dg)
		}
	}
	joined(d, dj)
	dLine := sshLine(d)
	for i, v := range vps {
		if !slices.Contains(itAuthorizedKeys(t, v), dLine) || countPrefix(v, "kvn-admin-") != 2 {
			t.Fatalf("%s: authorized_keys with D:\n%s", names[i], strings.Join(itAuthorizedKeys(t, v), "\n"))
		}
	}
	var frank struct {
		ID string `json:"id"`
	}
	d.must("client.add", map[string]any{"name": "frank"}, &frank)
	rv = struct {
		Kept       []string `json:"kept"`
		Dropped    []string `json:"dropped"`
		SSH        bool     `json:"ssh"`
		SSHRemoved []string `json:"ssh_removed"`
		SSHPending []string `json:"ssh_pending"`
	}{}
	logOf(a, "admin.revoke", map[string]any{"key": dj.KeyID}, &rv)
	slices.Sort(rv.SSHRemoved)
	if !rv.SSH || !slices.Equal(rv.SSHRemoved, names) || len(rv.SSHPending) != 0 || !slices.Contains(rv.Kept, "client/"+frank.ID) {
		t.Fatalf("admin.revoke of D: %+v", rv)
	}
	for i, v := range vps {
		keys := itAuthorizedKeys(t, v)
		if slices.Contains(keys, dLine) || !slices.Contains(keys, bLine) || countPrefix(v, "kvn-admin-") != 1 {
			t.Fatalf("%s: authorized_keys after revoking D:\n%s", names[i], strings.Join(keys, "\n"))
		}
	}
	foreignStays("after the revocations")
	onEveryNode("D's records re-signed on every node", func(m map[string]state.Record) bool {
		return m["client/"+frank.ID].Author == state.KeyID(oldID) && m["admin/"+dj.KeyID].Deleted
	})
	msg = d.fails("client.list", nil, "admin_key_refused")
	t.Logf("D after the revocation: %s", msg)
	_, end := d.runOp("server.upgrade", map[string]any{"names": []string{"vps1"}}, 5*time.Minute)
	if o := decodeEnd(t, end); o.Error == nil || o.Error.Code != "ssh_auth_failed" && o.Error.Code != "admin_key_refused" {
		t.Fatalf("server.upgrade by the revoked D: %s", end.Raw)
	} else {
		t.Logf("server.upgrade by the revoked D: %s: %s", o.Error.Code, o.Error.Message)
	}

	// 6. A is lost: B becomes the main device.
	start := time.Now()
	id, end := b.runOp("cluster.takeover", nil, 15*time.Minute)
	o := decodeEnd(t, end)
	if o.Error != nil {
		for _, e := range opEvents(b.rec.all(), id) {
			t.Log(e.Raw)
		}
		t.Fatalf("cluster.takeover: %s: %s", o.Error.Code, o.Error.Message)
	}
	t.Logf("cluster.takeover took %s: %s", time.Since(start).Round(time.Second), o.Result)
	var tk struct {
		ClusterID    string `json:"cluster_id"`
		OldClusterID string `json:"old_cluster_id"`
		Servers      []struct {
			Name string `json:"name"`
		} `json:"servers"`
		Others []string `json:"others"`
		Failed []any    `json:"failed"`
	}
	json.Unmarshal(o.Result, &tk)
	if tk.OldClusterID != oldID || tk.ClusterID == oldID || len(tk.Servers) != 3 || len(tk.Others) != 0 || len(tk.Failed) != 0 {
		t.Fatalf("cluster.takeover: %s", o.Result)
	}
	newID := tk.ClusterID
	b.must("cluster.state", nil, &bs)
	if !bs.Root || bs.ID != newID || bs.Servers != 3 {
		t.Fatalf("B after the takeover: %+v", bs)
	}
	newLine := sshLine(b)
	if !strings.HasSuffix(newLine, " kvn-cluster-"+newID) {
		t.Fatalf("B's SSH key after the takeover: %q", newLine)
	}
	for i, v := range vps {
		keys := itAuthorizedKeys(t, v)
		if !slices.Contains(keys, newLine) || countPrefix(v, "kvn-cluster-") != 1 || countPrefix(v, "kvn-admin-") != 0 {
			t.Fatalf("%s: authorized_keys after the takeover:\n%s", names[i], strings.Join(keys, "\n"))
		}
	}
	foreignStays("after the takeover")
	itEventually(t, 2*time.Minute, "three nodes in sync on the new root", nodesInSync(vps...))
	for i, v := range vps {
		var info agentapi.Info
		if err := itAgentGet(v, "/v1/info", &info); err != nil || info.ClusterID != newID {
			t.Fatalf("%s after the takeover: %+v %v", names[i], info, err)
		}
	}
	// The client app follows the new root (the nodes announce it).
	var s itClientState
	itEventually(t, 90*time.Second, "the client follows the new root", func() bool {
		s = refresh()
		return s.ClusterID == newID
	})
	if s.RootChangedAt == nil || s.Status.State != "active" {
		t.Fatalf("client after the takeover: %+v", s)
	}
	itWaitAccess(t, proxy, true, "after the takeover")
	download("after the takeover")
	// B works as the main device: the records of all came along.
	b.must("client.list", nil, &clients)
	have = nil
	for _, x := range clients.Clients {
		have = append(have, x.Name)
	}
	slices.Sort(have)
	if !slices.Equal(have, []string{"bob", "carol", "dave", "frank"}) {
		t.Fatalf("B's clients after the takeover: %v", have)
	}

	// The lost A, found again: it no longer reaches the nodes (the new
	// peering, its SSH key gone): a change is not delivered; a list is
	// its own copy with a warning per server (as with no network at all,
	// not admin_key_refused: docs/ADMINS.md 12.4).
	env, resp := a.call("client.add", map[string]any{"name": "zed"})
	if env.Error == nil || env.Error.Code != "not_delivered" && env.Error.Code != "server_unreachable" {
		t.Fatalf("A's client.add after the takeover: %s", resp)
	}
	t.Logf("A after the takeover: %s: %s", env.Error.Code, env.Error.Message)
	env, resp = a.call("client.list", nil)
	if l := strings.Join(env.Log, "\n"); env.Error == nil && (strings.Contains(l, "connected:") || strings.Count(l, "warning: vps") != 3) {
		t.Fatalf("A's client.list after the takeover: %s", resp)
	}
	_, end = a.runOp("server.upgrade", map[string]any{"names": []string{"vps1"}}, 5*time.Minute)
	if o := decodeEnd(t, end); o.Error == nil {
		t.Fatalf("server.upgrade by the lost A: %s", end.Raw)
	} else {
		t.Logf("server.upgrade by the lost A: %s: %s", o.Error.Code, o.Error.Message)
	}
	a.fails("admin.leave", nil, "bad_request")
	a.must("admin.leave", map[string]any{"force": true}, &left)
	// A joins the new network as a co-owner.
	aj, ag := pairAndGrant(b, a, map[string]any{"name": "old-main", "ssh": true, "ttl_sec": 900}, "old-main")
	if len(ag.SSHServers) != 3 {
		t.Fatalf("admin.grant of A: %+v", ag)
	}
	as = joined(a, aj)
	if as.ID != newID {
		t.Fatalf("A after joining again: %+v", as)
	}
	contains("client.list on A, joined again", logOf(a, "client.list", nil, nil), allVLESS...)
	aLine := sshLine(a)
	for i, v := range vps {
		if !slices.Contains(itAuthorizedKeys(t, v), aLine) || countPrefix(v, "kvn-admin-") != 1 {
			t.Fatalf("%s: authorized_keys after A joined again:\n%s", names[i], strings.Join(itAuthorizedKeys(t, v), "\n"))
		}
	}
	foreignStays("at the end")
	cl.must("vpn.stop", nil, nil)
	t.Logf("the whole test took %s", time.Since(testStart).Round(time.Second))
}
