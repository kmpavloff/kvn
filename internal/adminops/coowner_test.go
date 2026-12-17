package adminops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agent"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// Second admin devices with server login (docs/ADMINS.md, 4.2-4.5, 5): a
// co-owner logs in to the servers with its own SSH key, which the root key
// grants (admin_info) and every login over SSH puts into or takes out of
// root's authorized_keys; how to reach the servers comes from the
// server_ssh records. Here the servers' authorized_keys are real files
// (opsCluster.sshDir), and SSH lets in only a key that is in them.

// describeServers writes the server_ssh records of the root home's
// servers, as its server add and upgrade do.
func describeServers(t *testing.T, c *vlessCluster) {
	t.Helper()
	c.a.mu.Lock()
	defer c.a.mu.Unlock()
	cl, err := c.a.open(c.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	recs, err := cl.serverSSHRecords(cl.servers...)
	if err != nil || len(recs) != len(cl.servers) {
		t.Fatalf("server_ssh records: %d %v", len(recs), err)
	}
	if err := cl.commit(c.ctx, recs...); err != nil {
		t.Fatal(err)
	}
}

// coOwner makes j an admin of c with server login (or a helper with
// ssh false) and gives it SSH to the servers like the root's.
func coOwner(t *testing.T, c *vlessCluster, j *joiner, name string, withSSH bool) *GrantResult {
	t.Helper()
	j.a.SSHConnect = c.sshConnect(j.a, c.session)
	j.a.Login = c.login
	p, err := c.a.AdminPair(c.ctx, PairRequest{Name: name, SSH: withSSH})
	if err != nil || p.SSH != withSSH {
		t.Fatalf("pair: %+v %v", p, err)
	}
	ji, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link})
	if err != nil || ji.SSH != withSSH {
		t.Fatalf("join: %+v %v", ji, err)
	}
	if ri, err := c.a.AdminInspectRequest(c.ctx, ji.Request); err != nil || !ri.Valid || ri.SSH != withSSH {
		t.Fatalf("inspect: %+v %v", ri, err)
	}
	done := j.wait(j.ctx)
	g, err := c.a.AdminGrant(c.ctx, ji.Request, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, done); err != nil {
		t.Fatalf("join: %v\n%s", err, j.log.text())
	}
	return g
}

func lineOf(t *testing.T, h *admin.Home) string {
	t.Helper()
	_, line, err := h.ClusterSSH()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(line))
}

func (c *opsCluster) hasLine(name, line string) bool {
	return slices.Contains(c.authorizedKeys(name), line)
}

// login stands in for provision.Login (root recovery, takeover): the host
// key must be the server's, one of the keys must be in its authorized_keys;
// then the new cluster key is authorized, as the real login does.
func (c *vlessCluster) login(ctx context.Context, cfg provision.Config) (Conn, error) {
	var name string
	for n, h := range c.hosts() {
		if h == cfg.Target.Host {
			name = n
		}
	}
	c.mu.Lock()
	down := c.sshDown[name]
	c.mu.Unlock()
	if name == "" || down {
		return nil, fmt.Errorf("dial tcp %s: connection refused", cfg.Target.Addr())
	}
	hk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(c.hostKey))
	if err := cfg.HostKey(cfg.Target.Addr(), nil, hk); err != nil {
		return nil, err
	}
	ok := false
	for _, k := range append([]ssh.Signer{cfg.ClusterKey}, cfg.LoginKeys...) {
		ok = ok || c.keyAuthorized(name, k.PublicKey())
	}
	if !ok {
		return nil, fmt.Errorf("connect: %w (ssh: unable to authenticate)", provision.ErrRootLoginRejected)
	}
	line := strings.TrimSpace(string(cfg.AuthorizedKey))
	if !c.hasLine(name, line) {
		f, err := os.OpenFile(filepath.Join(c.sshDir[name], "authorized_keys"), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		fmt.Fprintln(f, line)
		f.Close()
	}
	return &testConn{c: c, name: name}, nil
}

// hosts maps the servers' names to their addresses (as in servers.json of
// the root home).
func (c *vlessCluster) hosts() map[string]string {
	out := map[string]string{}
	list, _ := (&admin.Home{Dir: c.h.Dir}).Servers()
	for _, s := range list {
		out[s.Name] = s.Host
	}
	return out
}

// testConn is a root shell on a test server: its authorized_keys, its
// agent's reroot, connections to its loopback API.
type testConn struct {
	c    *vlessCluster
	name string
}

func (x *testConn) Run(ctx context.Context, cmd string, stdin io.Reader) (string, error) {
	switch {
	case strings.Contains(cmd, " reroot "):
		return x.c.reroot(x.name, stdin)
	case strings.Contains(cmd, "/root/.ssh/authorized_keys"):
		return x.c.keysShell(x.name, cmd, stdin)
	}
	x.c.mu.Lock()
	x.c.ran[x.name] = append(x.c.ran[x.name], cmd)
	x.c.mu.Unlock()
	return "", nil
}

func (x *testConn) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	x.c.mu.Lock()
	addr := x.c.addrs[x.name]
	x.c.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (x *testConn) Close() error { return nil }

// reroot is "kvn-agent reroot" on server name: the store moves to the new
// root, and the agent starts again with it.
func (c *opsCluster) reroot(name string, stdin io.Reader) (string, error) {
	var req agentapi.RerootRequest
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		return "", err
	}
	c.mu.Lock()
	st, opts := c.stores[name], c.opts[name]
	c.mu.Unlock()
	res, err := agent.Reroot(st, filepath.Join(c.t.TempDir(), "backup.db"), req)
	if err != nil {
		return "", err
	}
	ag, err := agent.New(opts)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.agents[name] = ag
	c.mu.Unlock()
	b, _ := json.Marshal(res)
	return string(b), nil
}

// A co-owner: the root's invite offers server login, the new device sends
// its own SSH key, the root grants it (admin_info with the key, and the
// root's own line for the servers the co-owner installs) and puts it on
// every server it logs in to; the co-owner reaches the servers over SSH by
// the server_ssh records, upgrades one with its own key, and an SSH-only
// command of a helper is refused with no_ssh_key.
func TestAdminCoOwner(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	describeServers(t, c)
	ctx := c.ctx
	rootLine := lineOf(t, c.h)

	// vps3 cannot be logged in to at the grant: its line comes later.
	c.set(c.sshDown, "vps3", true)
	b := newJoiner(t, c, nil)
	g := coOwner(t, c, b, "Mac", true)
	if !g.SSH || len(g.SSHServers) != 3 {
		t.Fatalf("grant: %+v", g)
	}
	for _, r := range g.SSHServers {
		if r.OK != (r.Server != "vps3") || r.OK && r.Added != 1 {
			t.Fatalf("grant on %s: %+v", r.Server, r)
		}
	}
	bLine := lineOf(t, b.a.Home)
	if !strings.HasSuffix(bLine, " kvn-admin-"+g.Key) {
		t.Fatalf("the co-owner's line: %q", bLine)
	}
	for _, name := range []string{"vps1", "vps2"} {
		if !c.hasLine(name, bLine) || !c.hasLine(name, rootLine) {
			t.Fatalf("%s: %v", name, c.authorizedKeys(name))
		}
	}
	if c.hasLine("vps3", bLine) {
		t.Fatal("vps3 got the line while down")
	}
	// The records: the key's admin_info carries its line, the root's its
	// cluster key; both lists say so.
	for _, x := range []*Admin{c.a, b.a} {
		l, err := x.AdminList(ctx)
		if err != nil || len(l) != 2 || !l[0].SSH || !l[1].SSH || l[1].Name != "Mac" {
			t.Fatalf("admin list: %+v %v", l, err)
		}
	}
	rep, _ := c.h.Replica()
	if lines := adminSSHLines(rep); lines[g.Key] != bLine || lines[rep.ClusterID()] != rootLine {
		t.Fatalf("admin SSH lines: %v", lines)
	}
	if info, _ := b.a.ClusterState(ctx); !info.SSH || info.Servers != 3 {
		t.Fatalf("the co-owner's state: %+v", info)
	}
	// Its servers come from the server_ssh records.
	srvs, err := b.a.ServerList(ctx)
	if err != nil || len(srvs) != 3 {
		t.Fatalf("servers of the co-owner: %+v %v", srvs, err)
	}
	for _, s := range srvs {
		if !s.Managed || s.Host == "" {
			t.Fatalf("server of the co-owner: %+v", s)
		}
	}

	// The root's next login over SSH to vps3 adds the line (any SSH
	// operation does: here an upgrade).
	c.set(c.sshDown, "vps3", false)
	upgrade := func(x *Admin) {
		x.AgentBinary = func(string) ([]byte, error) { return []byte("agent"), nil }
		x.UpgradeSyncTimeout = 200 * time.Millisecond
		x.Upgrade = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
			name := c.names[cfg.NodeID]
			if !c.keyAuthorized(name, cfg.ClusterKey.PublicKey()) {
				return nil, fmt.Errorf("%s: ssh: unable to authenticate", name)
			}
			return &provision.Result{}, nil
		}
	}
	upgrade(c.a)
	upgrade(b.a)
	inSync(c)
	c.set(c.vdown, "vps3", true) // its health comes over SSH, from the test's agent API
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps3"}}); err != nil {
		t.Fatalf("upgrade by the root: %v\n%s", err, c.log.text())
	}
	if !c.hasLine("vps3", bLine) {
		t.Fatalf("vps3 after the root's upgrade: %v", c.authorizedKeys("vps3"))
	}
	// The co-owner upgrades with its own key.
	b.log.text()
	if _, err := b.a.ServerUpgrade(b.ctx, ServerUpgradeRequest{Names: []string{"vps3"}}); err != nil {
		t.Fatalf("upgrade by the co-owner: %v\n%s", err, b.log.text())
	}
	c.set(c.vdown, "vps3", false)

	// A helper: no SSH key, no line, no SSH-only commands.
	h := newJoiner(t, c, nil)
	hg := coOwner(t, c, h, "Tab", false)
	if hg.SSH || len(hg.SSHServers) != 0 || h.a.Home.HasClusterSSH() {
		t.Fatalf("helper grant: %+v", hg)
	}
	if _, err := h.a.ServerUpgrade(h.ctx, ServerUpgradeRequest{All: true}); CodeOf(err) != CodeNoSSHKey {
		t.Fatalf("upgrade by a helper: %v", err)
	}
	h.a.AgentBinary = func(string) ([]byte, error) { return nil, nil }
	if _, err := h.a.ServerAdd(h.ctx, ServerAddRequest{LoginRequest: LoginRequest{Host: "203.0.113.9", Password: "x"}}); CodeOf(err) != CodeNoSSHKey {
		t.Fatalf("server add by a helper: %v", err)
	}
	if l, _ := h.a.ServerList(h.ctx); len(l) != 3 || l[0].Managed {
		t.Fatalf("servers of a helper: %+v", l)
	}

	// The helper claims server login for itself (admin_info by its own
	// key): nobody takes it; a login of the root does not add it.
	hpriv, _ := h.a.Home.AdminKey()
	hrep, _ := h.a.Home.Replica()
	_, fake, _ := sshGenerate(t, "kvn-admin-"+hg.Key)
	if _, err := admin.Sign(hrep, hpriv, model.KindAdminInfo, hg.Key, model.AdminDetails{Name: "Tab", SSHKey: fake}, false); err != nil {
		t.Fatal(err)
	}
	h.a.Home.SaveReplica(hrep)
	if _, err := h.a.ClientList(h.ctx); err != nil {
		t.Fatal(err)
	}
	c.set(c.vdown, "vps1", true)
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps1"}}); err != nil {
		t.Fatal(err)
	}
	c.set(c.vdown, "vps1", false)
	if c.hasLine("vps1", fake) || !c.hasLine("vps1", bLine) {
		t.Fatalf("vps1 after a self-granted login: %v", c.authorizedKeys("vps1"))
	}

	// A line that is not kvn's, and one of a key nobody granted, on a
	// server: the first stays, the second goes at the next login.
	_, stranger, _ := sshGenerate(t, "kvn-admin-0000000000000000")
	_, hoster, _ := sshGenerate(t, "hoster@panel")
	appendLine(t, c, "vps2", stranger)
	appendLine(t, c, "vps2", hoster)
	c.set(c.vdown, "vps2", true)
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps2"}}); err != nil {
		t.Fatal(err)
	}
	c.set(c.vdown, "vps2", false)
	if c.hasLine("vps2", stranger) || !c.hasLine("vps2", hoster) || !c.hasLine("vps2", rootLine) || !c.hasLine("vps2", bLine) {
		t.Fatalf("vps2: %v", c.authorizedKeys("vps2"))
	}
}

// inSync makes every server's neighbours in sync (after an upgrade).
func inSync(c *vlessCluster) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for n := range c.agents {
		c.health[n] = func(h *agentapi.Health) {
			for i := range h.Peers {
				h.Peers[i].InSync, h.Peers[i].LastSync, h.Peers[i].Error = true, h.Time.Add(time.Second), ""
			}
		}
	}
}

func sshGenerate(t *testing.T, comment string) ([]byte, string, error) {
	t.Helper()
	priv, line, err := sshx.GenerateKey(comment)
	if err != nil {
		t.Fatal(err)
	}
	return priv, strings.TrimSpace(string(line)), nil
}

func appendLine(t *testing.T, c *vlessCluster, name, line string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(c.sshDir[name], "authorized_keys"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, line)
	f.Close()
}

// Revoking a co-owner takes its line off every server the root logs in to
// at once and names the ones left (ssh_pending); the next login there
// takes it off too. A helper's revocation names none.
func TestAdminRevokeCoOwner(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	describeServers(t, c)
	ctx := c.ctx
	b := newJoiner(t, c, nil)
	g := coOwner(t, c, b, "Mac", true)
	bLine := lineOf(t, b.a.Home)
	h := newJoiner(t, c, nil)
	hg := coOwner(t, c, h, "Tab", false)

	if p, err := c.a.AdminRevokePlan(ctx, "Mac", false); err != nil || !p.SSH || p.Key != g.Key || p.Name != "Mac" {
		t.Fatalf("plan: %+v %v", p, err)
	}
	c.set(c.sshDown, "vps2", true)
	res, err := c.a.AdminRevoke(ctx, g.Key, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SSH || strings.Join(res.SSHRemoved, ",") != "vps1,vps3" || strings.Join(res.SSHPending, ",") != "vps2" {
		t.Fatalf("revoke: %+v", res)
	}
	if c.hasLine("vps1", bLine) || c.hasLine("vps3", bLine) || !c.hasLine("vps2", bLine) {
		t.Fatal("the co-owner's line after the revocation")
	}
	mustContain(t, c.log.text(), "vps2: the key's server login is still there")
	// Its SSH is refused now where the line went.
	if _, err := b.a.connectSSH(ctx, admin.Server{Name: "vps1", NodeID: c.node("vps1"), Host: "198.51.100.1", HostKey: c.hostKey}); err == nil {
		t.Fatal("the revoked co-owner logs in to vps1")
	}
	// The next login over SSH to vps2 takes the line off.
	c.set(c.sshDown, "vps2", false)
	c.a.AgentBinary = func(string) ([]byte, error) { return []byte("agent"), nil }
	c.a.UpgradeSyncTimeout = 200 * time.Millisecond
	c.a.Upgrade = func(context.Context, provision.Config) (*provision.Result, error) { return &provision.Result{}, nil }
	inSync(c)
	c.set(c.vdown, "vps2", true)
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps2"}}); err != nil {
		t.Fatal(err)
	}
	if c.hasLine("vps2", bLine) {
		t.Fatal("vps2 kept the revoked line")
	}
	c.set(c.vdown, "vps2", false)
	// Its commands: refused inside VLESS, and over SSH after that: the
	// key is refused (admin_key_refused), not "no answer" or the local
	// copy without a word.
	_, err = b.a.ClientList(b.ctx)
	codeIs(t, err, CodeAdminKeyRefused)

	// A helper had no login: nothing pending.
	res, err = c.a.AdminRevoke(ctx, hg.Key, false, nil)
	if err != nil || res.SSH || len(res.SSHPending) != 0 || len(res.SSHRemoved) != 0 {
		t.Fatalf("helper revoke: %+v %v", res, err)
	}
	// The root key and an unknown key.
	_, err = c.a.AdminRevoke(ctx, mustClusterID(t, c), false, nil)
	codeIs(t, err, CodeRootKey)
	_, err = c.a.AdminRevoke(ctx, "0011223344556677", false, nil)
	codeIs(t, err, CodeNotFound)
	_, err = c.a.AdminRevoke(ctx, g.Key, false, nil)
	codeIs(t, err, CodeAlreadyRevoked)
	_, err = c.a.AdminRevoke(ctx, g.Key, false, []string{})
	codeIs(t, err, CodeBadRequest)
}

// Revoking with discard and a choice (docs/ADMINS.md, 2.1, 5.1): the plan
// lists what the key signed by group, servers kept by default, people and
// devices dropped, the service records always kept, its admin_info never;
// exactly the kept ones are re-signed; a person the key only paused goes
// with the rest.
func TestAdminRevokeKeep(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2")
	ctx := c.ctx
	b := newJoiner(t, c, nil)
	g := coOwner(t, c, b, "Mac", false)
	// The root's client alice exists (readyCluster); the key pauses it,
	// adds bob with a device, retires vps2 and writes a server_ssh.
	if _, err := b.a.ClientSetStatus(b.ctx, "alice", ActionPause); err != nil {
		t.Fatal(err)
	}
	if _, err := b.a.ClientAdd(b.ctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.a.DeviceAdd(b.ctx, DeviceAddRequest{Client: "bob", Name: "phone", Type: model.DeviceRouter}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.a.ServerSet(b.ctx, "vps2", "retiring", false); err != nil {
		t.Fatal(err)
	}
	brep, _ := b.a.Home.Replica()
	bpriv, _ := b.a.Home.AdminKey()
	ss, _ := admin.Sign(brep, bpriv, model.KindServerSSH, c.node("vps1"), model.ServerSSH{Host: "198.51.100.1", Port: 22, HostKey: c.hostKey}, false)
	b.a.Home.SaveReplica(brep)
	if _, err := b.a.ClientList(b.ctx); err != nil { // delivers it
		t.Fatal(err)
	}
	_ = ss

	p, err := c.a.AdminRevokePlan(ctx, g.Key, true)
	if err != nil {
		t.Fatal(err)
	}
	byRef := map[string]RevokeItem{}
	var groups []string
	for _, it := range p.Items {
		byRef[it.Ref] = it
		if len(groups) == 0 || groups[len(groups)-1] != it.Group {
			groups = append(groups, it.Group)
		}
	}
	if strings.Join(groups, ",") != "servers,people,devices,service" {
		t.Fatalf("groups %v: %+v", groups, p.Items)
	}
	node := "node/" + c.node("vps2")
	if it := byRef[node]; !it.Keep || !it.Choice || it.Name != "vps2" {
		t.Fatalf("server: %+v", it)
	}
	alice := ""
	for ref, it := range byRef {
		if it.Kind == model.KindClient && it.Name == "alice" {
			alice = ref
		}
		switch it.Group {
		case RevokePeople, RevokeDevices:
			if it.Keep || !it.Choice {
				t.Fatalf("%s: %+v", ref, it)
			}
		case RevokeService:
			if !it.Keep || it.Choice {
				t.Fatalf("%s: %+v", ref, it)
			}
		case RevokeAdmins:
			if it.Keep || it.Choice {
				t.Fatalf("%s: %+v", ref, it)
			}
		}
	}
	if alice == "" {
		t.Fatalf("the paused client is not in the plan: %+v", p.Items)
	}
	if it := byRef["server_ssh/"+c.node("vps1")]; it.Group != RevokeService {
		t.Fatalf("server_ssh: %+v", it)
	}
	// Without discard: everything kept, nothing to choose.
	p2, _ := c.a.AdminRevokePlan(ctx, g.Key, false)
	for _, it := range p2.Items {
		if it.Choice || it.Keep != (it.Group != RevokeAdmins) {
			t.Fatalf("plan without discard: %+v", it)
		}
	}

	// Revoke keeping the device only (the server goes: not chosen).
	var device string
	for ref, it := range byRef {
		if it.Group == RevokeDevices {
			device = ref
		}
	}
	_, err = c.a.AdminRevoke(ctx, g.Key, true, []string{"server_ssh/" + c.node("vps1")}) // always kept, not a choice
	codeIs(t, err, CodeBadRequest)
	_, err = c.a.AdminRevoke(ctx, g.Key, true, []string{"nonsense"})
	codeIs(t, err, CodeBadRequest)
	res, err := c.a.AdminRevoke(ctx, g.Key, true, []string{device, "client/c-000000000000"})
	if err != nil {
		t.Fatal(err)
	}
	kept := strings.Join(res.Kept, " ")
	bob := byRef[device].Needs
	if len(bob) != 1 || !strings.Contains(kept, bob[0]) {
		t.Fatalf("the device's person was not kept with it: %v, kept %v", bob, res.Kept)
	}
	mustContain(t, c.log.text(), "keeping "+bob[0]+" too", "keep: client/c-000000000000 is not signed by")
	if !strings.Contains(kept, device) || !strings.Contains(kept, "server_ssh/") ||
		strings.Contains(kept, node) || strings.Contains(kept, alice) || len(res.Kept)+len(res.Dropped) != len(res.Records) {
		t.Fatalf("revoke: %+v", res)
	}
	for _, name := range []string{"vps1", "vps2"} {
		rep := c.agents[name].Replica()
		if r, ok := rep.Get(model.KindDevice, strings.TrimPrefix(device, "device/")); !ok || r.Author != state.KeyID(mustClusterID(t, c)) {
			t.Fatalf("%s: the kept device: %+v", name, r)
		}
		// The client the key only paused is gone entirely, as is the
		// node record it changed (no tombstone: not removed, no record).
		if _, ok := rep.Get(model.KindClient, strings.TrimPrefix(alice, "client/")); ok {
			t.Fatalf("%s: alice kept", name)
		}
		if _, ok := rep.Get(model.KindNode, c.node("vps2")); ok {
			t.Fatalf("%s: the node record the key changed kept", name)
		}
		if len(rep.AuthoredBy(state.KeyID(g.Key))) != 0 {
			t.Fatalf("%s: records of the revoked key", name)
		}
	}
}

// The overwrite note (docs/ADMINS.md, 6): a change of this home replaced
// by another admin's version within minutes is said at the next sync.
func TestAdminOverwriteNote(t *testing.T) {
	c := readyCluster(t, "vps1")
	b := newJoiner(t, c, nil)
	coOwner(t, c, b, "Mac", false)
	var got []Overwrite
	ctx := WithReporter(context.Background(), &overwriteLog{logReporter: c.log, got: &got})
	if _, err := c.a.ClientSet(ctx, "alice", Limits{MaxDevices: ptr(3)}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.a.ClientSetStatus(b.ctx, "alice", ActionPause); err != nil {
		t.Fatal(err)
	}
	c.log.text()
	if _, err := c.a.ClientList(ctx); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), `warning: client alice was changed by admin "Mac" after your change`)
	if len(got) != 1 || got[0].Kind != model.KindClient || got[0].Name != "alice" || got[0].ByName != "Mac" || got[0].Deleted {
		t.Fatalf("overwrites: %+v", got)
	}
	// Once only, and not for the other admin's own changes.
	if _, err := c.a.ClientList(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.log.text(), "after your change") {
		t.Fatal("said twice")
	}
}

type overwriteLog struct {
	*logReporter
	got *[]Overwrite
}

func (o *overwriteLog) Overwritten(x Overwrite) { *o.got = append(*o.got, x) }

func ptr[T any](v T) *T { return &v }

// The new device may drop the server login an invite offers (a helper):
// no SSH key in the request, none in the home.
func TestAdminJoinNoSSH(t *testing.T) {
	c := readyCluster(t, "vps1")
	j := newJoiner(t, c, nil)
	p, err := c.a.AdminPair(c.ctx, PairRequest{SSH: true})
	if err != nil {
		t.Fatal(err)
	}
	ji, err := j.a.AdminJoin(j.ctx, JoinRequest{Link: p.Link, Name: "x", SSH: ptr(false)})
	if err != nil || ji.SSH {
		t.Fatalf("join: %+v %v", ji, err)
	}
	ri, _ := c.a.AdminInspectRequest(c.ctx, ji.Request)
	if ri.SSH {
		t.Fatal("a request without an SSH key offers server login")
	}
	if l, err := j.a.Home.JoinSSH(); l != nil || err != nil {
		t.Fatalf("an SSH key made: %q %v", l, err)
	}
	done := j.wait(j.ctx)
	g, err := c.a.AdminGrant(c.ctx, ji.Request, "")
	if err != nil || g.SSH {
		t.Fatalf("grant: %+v %v", g, err)
	}
	if err := waitErr(t, done); err != nil {
		t.Fatal(err)
	}
	if j.a.Home.HasClusterSSH() {
		t.Fatal("a helper with an SSH key")
	}
	mustContain(t, c.log.text(), "the device asked for no server login")
}

// "Become the main device" (docs/ADMINS.md, 5.2): the main device is lost;
// the co-owner moves the servers to a new root key made here, logging in
// with its own SSH key (the host keys from the records), the old cluster
// key and every admin device key taken off; a server it cannot log in to
// stays behind (failed, others); its home is set aside and the new one is
// the root; the lost home's key is refused. A helper and the root cannot.
func TestAdminTakeover(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	describeServers(t, c)
	b := newJoiner(t, c, nil)
	g := coOwner(t, c, b, "Mac", true)
	h := newJoiner(t, c, nil)
	coOwner(t, c, h, "Tab", false)
	rootLine, bLine := lineOf(t, c.h), lineOf(t, b.a.Home)
	oldID := mustClusterID(t, c)

	_, err := c.a.Takeover(c.ctx, c.h.Dir+".aside")
	codeIs(t, err, CodeNotAdmin)
	_, err = h.a.Takeover(h.ctx, h.a.Home.Dir+".aside")
	codeIs(t, err, CodeNoSSHKey)
	codeIs(t, (&Admin{Home: &admin.Home{Dir: t.TempDir()}}).CheckTakeover(), CodeNotAdmin)

	// The thief of the main device revoked nothing yet; vps3 is down.
	c.set(c.sshDown, "vps3", true)
	c.set(c.vdown, "vps3", true)
	aside := b.a.Home.Dir + ".previous"
	res, err := b.a.Takeover(b.ctx, aside)
	if err != nil {
		t.Fatalf("takeover: %v\n%s", err, b.log.text())
	}
	if res.OldClusterID != oldID || res.ClusterID == oldID || len(res.Servers) != 2 || len(res.Failed) != 1 || res.Failed[0].Name != "vps3" ||
		strings.Join(res.Others, ",") != "vps3" {
		t.Fatalf("takeover: %+v", res)
	}
	info, err := b.a.ClusterState(b.ctx)
	if err != nil || !info.Root || info.ID != res.ClusterID || info.AdminKey != res.ClusterID || !info.SSH || info.Recovery == nil {
		t.Fatalf("the new main device: %+v %v", info, err)
	}
	if prev := (&admin.Home{Dir: aside}); !prev.Initialized() {
		t.Fatal("the previous home was not set aside")
	}
	if _, err := os.Stat(b.a.Home.Dir + ".takeover"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the takeover home left behind")
	}
	newLine := lineOf(t, b.a.Home)
	for _, name := range []string{"vps1", "vps2"} {
		if id := c.agent(name).Replica().ClusterID(); id != res.ClusterID {
			t.Fatalf("%s is in %s", name, id)
		}
		keys := c.authorizedKeys(name)
		if slices.Contains(keys, rootLine) || slices.Contains(keys, bLine) || !slices.Contains(keys, newLine) {
			t.Fatalf("%s: %v", name, keys)
		}
	}
	// vps3 stays in the old cluster, with the old lines.
	if c.agent("vps3").Replica().ClusterID() != oldID || !c.hasLine("vps3", rootLine) {
		t.Fatal("vps3 was touched")
	}
	// The records: re-signed by the new root; the servers moved described
	// (server_ssh), no admin grants or descriptions.
	nrep, _ := b.a.Home.Replica()
	v, _ := model.NewView(nrep)
	if len(v.Clients) != 1 || len(serverSSHs(nrep, v)) != 2 || len(nrep.List(state.KindAdmin)) != 0 || len(nrep.List(model.KindAdminInfo)) != 0 {
		t.Fatalf("new records: %d clients, %d server_ssh, %+v", len(v.Clients), len(serverSSHs(nrep, v)), nrep.List(model.KindAdminInfo))
	}
	// The new main device manages the network: inside VLESS, and over
	// SSH with its new key.
	if _, err := b.a.ClientAdd(b.ctx, "zed", Limits{}); err != nil {
		t.Fatalf("after the takeover: %v\n%s", err, b.log.text())
	}
	if l, _ := b.a.AdminList(b.ctx); len(l) != 1 || !l[0].Root || !l[0].Self {
		t.Fatalf("admins after the takeover: %+v", l)
	}
	// The lost device's home, if found, reaches no server it moved: the
	// peer credential is new (inside VLESS) and its SSH key is gone.
	_, err = c.a.ClientAdd(c.ctx, "eve", Limits{})
	codeIs(t, err, CodeNotDelivered)
	mustContain(t, c.log.text(), "vps1: ", "user not accepted", "unable to authenticate")
	_ = g
}

// A takeover that moves nothing (no server lets the co-owner in: its line
// was taken off) leaves the home as it was, and can be tried again.
func TestAdminTakeoverRefused(t *testing.T) {
	c := readyCluster(t, "vps1")
	describeServers(t, c)
	b := newJoiner(t, c, nil)
	coOwner(t, c, b, "Mac", true)
	bLine := lineOf(t, b.a.Home)
	// Whoever holds the main device took the line off.
	keys := c.authorizedKeys("vps1")
	keys = slices.DeleteFunc(keys, func(l string) bool { return l == bLine })
	os.WriteFile(filepath.Join(c.sshDir["vps1"], "authorized_keys"), []byte(strings.Join(keys, "\n")+"\n"), 0o600)
	before := strings.Join(c.authorizedKeys("vps1"), "\n")
	_, err := b.a.Takeover(b.ctx, b.a.Home.Dir+".previous")
	codeIs(t, err, CodeSSHAuth)
	if info, _ := b.a.ClusterState(b.ctx); info.Root || !b.a.Home.Initialized() {
		t.Fatalf("the home after a refused takeover: %+v", info)
	}
	if _, err := os.Stat(b.a.Home.Dir + ".takeover"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the takeover home left behind")
	}
	if after := strings.Join(c.authorizedKeys("vps1"), "\n"); after != before {
		t.Fatalf("vps1 changed:\n%s", after)
	}
	if !bytes.Equal([]byte(c.agent("vps1").Replica().ClusterID()), []byte(mustClusterID(t, c))) {
		t.Fatal("vps1 moved")
	}
}

// A server another admin installed, which this home has not seen yet, is
// reached by the first command that syncs and brings its records (node,
// server_ssh), not only by the next one: it counts in the delivery, and
// the command may name it.
func TestAdminServerLearnedInSync(t *testing.T) {
	c := readyCluster(t, "vps1", "vps2", "vps3")
	describeServers(t, c)
	ctx := c.ctx
	// The root home forgets vps3, as if another admin had installed it.
	id3 := c.agents["vps3"].Identity().NodeID()
	if err := c.h.RemoveServer("vps3"); err != nil {
		t.Fatal(err)
	}
	rep, _ := c.h.Replica()
	root, _ := c.h.RootKey()
	fresh := state.NewReplica(root)
	var keep []state.Record
	for _, r := range rep.Records() {
		if r.ID != id3 {
			keep = append(keep, r)
		}
	}
	if _, errs := fresh.ApplyAll(keep); len(errs) > 0 {
		t.Fatal(errs[0])
	}
	if err := c.h.SaveReplica(fresh); err != nil {
		t.Fatal(err)
	}
	c.a.AgentBinary = func(string) ([]byte, error) { return []byte("agent"), nil }
	c.a.UpgradeSyncTimeout = 200 * time.Millisecond
	c.a.Upgrade = func(ctx context.Context, cfg provision.Config) (*provision.Result, error) {
		return &provision.Result{}, nil
	}
	inSync(c)
	c.set(c.vdown, "vps3", true) // its health comes over SSH, from the test's agent API
	c.log.text()
	if _, err := c.a.ServerUpgrade(ctx, ServerUpgradeRequest{Names: []string{"vps3"}}); err != nil {
		t.Fatalf("upgrade of a server learned in the sync: %v\n%s", err, c.log.text())
	}
	c.set(c.vdown, "vps3", false)
	mustContain(t, c.log.text(), "vps3 over SSH")
	if _, err := c.a.ClientAdd(ctx, "bob", Limits{}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.log.text(), "delivered to 3 of 3 servers")
}
