package kvncore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/secret"
)

// populated is an admin app with a cluster, a server, a client with an
// app device (enrolled in a second app) and a router, and the strings
// that must never lie in the clear in either app's directory.
type populated struct {
	node          *fakenode.Node
	agents        string
	a, b          *testCore
	keyA, keyB    []byte
	dirA, dirB    string
	secrets       []string
	phoneDeviceID string
}

func populate(t *testing.T) *populated {
	t.Helper()
	p := &populated{node: fakenode.New(t), agents: agentDir(t), keyA: newKey(), keyB: newKey()}
	p.dirA = filepath.Join(t.TempDir(), "admin-app")
	p.dirB = filepath.Join(t.TempDir(), "client-app")
	p.a = openCore(t, p.dirA, p.keyA, p.node, p.agents)
	p.a.must("cluster.create", map[string]any{"name": "fam-q7Zx"}, nil)
	if _, end := p.a.runOp("server.add", map[string]any{"host": "vps-k3Lm.example", "password": "pw", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	p.a.must("client.add", map[string]any{"name": "alice-w9Rt"}, nil)
	var phone struct {
		DeviceID string `json:"device_id"`
		Invite   struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	p.a.must("device.add", map[string]any{"client": "alice-w9Rt", "name": "phone", "invite": true}, &phone)
	p.phoneDeviceID = phone.DeviceID
	var router struct {
		Links []struct{ URL string } `json:"links"`
	}
	p.a.must("device.add", map[string]any{"client": "alice-w9Rt", "name": "router", "type": "router"}, &router)
	routerUUID := strings.TrimPrefix(router.Links[0].URL, "vless://")
	routerUUID = routerUUID[:strings.IndexByte(routerUUID, '@')]

	p.b = openCore(t, p.dirB, p.keyB, p.node, "")
	p.b.must("profile.accept", map[string]any{"link": phone.Invite.Link}, nil)
	var cfg struct {
		Profile struct {
			Servers []struct {
				VLESS struct {
					UUID string `json:"uuid"`
				} `json:"vless"`
			} `json:"servers"`
		} `json:"profile"`
	}
	p.b.must("vpn.config", nil, &cfg)
	phoneUUID := cfg.Profile.Servers[0].VLESS.UUID
	if len(phoneUUID) != 36 || len(routerUUID) != 36 {
		t.Fatalf("uuids %q %q", phoneUUID, routerUUID)
	}
	p.secrets = []string{phoneUUID, routerUUID, "alice-w9Rt", "fam-q7Zx", "vps-k3Lm"}
	return p
}

func (p *populated) reopen(t *testing.T) {
	t.Helper()
	p.a.Close()
	p.b.Close()
	p.a = openCore(t, p.dirA, p.keyA, p.node, p.agents)
	p.b = openCore(t, p.dirB, p.keyB, p.node, "")
}

// forms are the ways s can show in a file in the clear: as is, and inside
// base64 (record payloads are []byte in JSON) at each of the three
// alignments, without the edge groups that depend on the neighbours.
func forms(s string) []string {
	out := []string{s}
	for k := range 3 {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, k), s...))
		if k > 0 {
			enc = enc[4:]
		}
		if len(enc) > 8 {
			out = append(out, enc[:len(enc)-4])
		}
	}
	return out
}

func holds(b []byte, secret string) bool {
	for _, f := range forms(secret) {
		if bytes.Contains(b, []byte(f)) {
			return true
		}
	}
	return false
}

// assertNoPlain fails if any file under dir holds one of the secrets (as
// is or base64-encoded) or parses as JSON, or a temporary file of an
// atomic write is left.
func assertNoPlain(t *testing.T, dir string, secrets []string) {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		if strings.HasPrefix(d.Name(), ".") {
			t.Errorf("temporary file left: %s", path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if holds(b, s) {
				t.Errorf("%s holds %q in the clear", path, s)
			}
		}
		if json.Valid(b) {
			t.Errorf("%s is plain JSON", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("no files under %s", dir)
	}
}

// assertSealed checks that every file of the app's data is sealed (all
// but the public SSH keys and the xray cache) and the storage is in the
// current format.
func assertSealed(t *testing.T, dir string, key []byte) {
	t.Helper()
	s, _ := secret.NewSealed(key)
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && d.Name() == "cache" {
				return filepath.SkipDir
			}
			return err
		}
		if strings.HasSuffix(path, ".pub") {
			return nil
		}
		if raw, err := os.ReadFile(path); err != nil || !secret.IsSealed(raw) {
			t.Errorf("%s is not sealed (%v)", path, err)
		}
		return nil
	})
	if v, err := s.Read(filepath.Join(dir, checkFile)); err != nil || string(v) != string(checkValue(storageFormat)) {
		t.Errorf("storage.check: %q %v", v, err)
	}
}

// activeIn reads the active entry of a sealed index (accesses or
// networks) of a closed app directory.
func activeIn(t *testing.T, path string, key []byte) string {
	t.Helper()
	s, _ := secret.NewSealed(key)
	b, err := s.Read(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var x struct {
		Active string `json:"active"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		t.Fatal(err)
	}
	return x.Active
}

// accessDirIn is the active access's directory of an app directory.
func accessDirIn(t *testing.T, dir string, key []byte) string {
	t.Helper()
	return filepath.Join(dir, "client", activeIn(t, filepath.Join(dir, "client", "accesses.json"), key))
}

// homeDirIn is the active managed network's directory of an app directory.
func homeDirIn(t *testing.T, dir string, key []byte) string {
	t.Helper()
	return filepath.Join(dir, "admins", activeIn(t, filepath.Join(dir, "admins", "networks.json"), key))
}

// accessDir is the active access's directory of an open test core.
func accessDir(t *testing.T, c *testCore) string {
	t.Helper()
	_, id, err := c.accesses.Active()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(c.dir, "client", id)
}

// toV2 turns an app directory of the current format with one access and
// one managed network into what an app of storage format 2 left: the
// same sealed files, byte for byte, in client/ and admin/ (a takeover in
// progress in admin.takeover/), no indexes, storage.check of format 2.
func toV2(t *testing.T, dir string, key []byte) {
	t.Helper()
	s, _ := secret.NewSealed(key)
	if _, err := os.Stat(filepath.Join(dir, "client", "accesses.json")); err == nil {
		adir := accessDirIn(t, dir, key)
		for _, f := range []string{"state.json", "device.key"} {
			if err := os.Rename(filepath.Join(adir, f), filepath.Join(dir, "client", f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		if err := os.Remove(adir); err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(dir, "client", "accesses.json"))
	}
	if _, err := os.Stat(filepath.Join(dir, "admins", "networks.json")); err == nil {
		home := homeDirIn(t, dir, key)
		for _, m := range [][2]string{{home, "admin"}, {home + ".takeover", "admin.takeover"}} {
			if err := os.Rename(m[0], filepath.Join(dir, m[1])); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		os.Remove(filepath.Join(dir, "admins", "networks.json"))
		os.Remove(filepath.Join(dir, "admins"))
	}
	if err := s.Write(filepath.Join(dir, checkFile), []byte("kvn storage key check v2")); err != nil {
		t.Fatal(err)
	}
}

// snapshot is what the app sees of its stored data, without the network.
func snapshot(t *testing.T, p *populated) string {
	t.Helper()
	var out []string
	for _, c := range []struct {
		core   *testCore
		method string
	}{{p.a, "cluster.state"}, {p.a, "server.list"}, {p.a, "admin.list"}, {p.b, "profile.state"}, {p.b, "vpn.config"}, {p.b, "vpn.servers"}} {
		env, raw := c.core.call(c.method, nil)
		if env.Error != nil {
			t.Fatalf("%s: %s", c.method, raw)
		}
		out = append(out, c.method+" "+string(env.Result))
	}
	return strings.Join(out, "\n")
}

// downgrade turns a directory into what an app before storage format 2
// left: the same keys (sealed), data files in the clear, storage.check
// of format 1.
func downgrade(t *testing.T, dir string, key []byte) {
	t.Helper()
	toV2(t, dir, key)
	s, _ := secret.NewSealed(key)
	for _, rel := range legacyDataFiles() {
		p := filepath.Join(dir, rel)
		b, err := s.Read(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		if err := secret.WriteFile(p, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Write(filepath.Join(dir, checkFile), []byte("kvn storage key check v1")); err != nil {
		t.Fatal(err)
	}
}

// Everything works on sealed storage, and after the operations no file in
// either app's directory holds a credential, a name or an address in the
// clear.
func TestStorageSealed(t *testing.T) {
	p := populate(t)
	p.a.must("client.list", nil, nil)
	p.a.must("device.list", nil, nil)
	p.a.must("server.status", nil, nil)
	p.a.must("usage.list", nil, nil)
	p.b.must("profile.refresh", nil, nil)
	p.b.must("vpn.select", map[string]any{"server": ""}, nil)
	// Split tunnelling settings and an imported list (docs/M5.md, 5): which
	// sites go around the VPN is personal.
	// A list by URL and its downloaded copy, and a preset, too.
	src := newListSources(t)
	src.set("lists.example.org/list-u5Tq.txt", "dl-m3Kd.kvn-test.org\n")
	p.node.Internet = src.dial
	p.b.accesses.SetListRoots(src.roots)
	p.b.must("routing.set", map[string]any{"mode": "except", "rules": []map[string]string{{"entry": "bank-x4Qz.example.ru", "action": "direct"}},
		"lists": []map[string]any{{"id": "l", "name": "list-p2Vb", "action": "direct", "enabled": true, "text": "site-h8Nc.example.org\n"},
			{"id": "u", "url": "https://lists.example.org/list-u5Tq.txt", "action": "direct", "enabled": true},
			{"preset": "ru-direct", "enabled": true}}}, nil)
	p.b.rec.wait(10*time.Second, func(e event) bool { return e.Type == "routing.updated" })
	// Per app (docs/M5.md, 5): which apps are installed is personal too.
	p.b.must("routing.apps_set", map[string]any{"mode": "exclude", "packages": []string{"org.example.appq7Wd"}}, nil)
	p.secrets = append(p.secrets, "bank-x4Qz", "list-p2Vb", "site-h8Nc", "appq7Wd", "list-u5Tq", "dl-m3Kd")
	before := snapshot(t, p)
	_, routingBefore := p.b.call("routing.get", nil)
	_, appsBefore := p.b.call("routing.apps_get", nil)
	p.reopen(t)
	if after := snapshot(t, p); after != before {
		t.Fatalf("after reopen:\n%s\nbefore:\n%s", after, before)
	}
	if _, routingAfter := p.b.call("routing.get", nil); routingAfter != routingBefore || strings.Count(routingAfter, `"active":true`) != 3 {
		t.Fatalf("routing after reopen:\n%s\nbefore:\n%s", routingAfter, routingBefore)
	}
	if _, appsAfter := p.b.call("routing.apps_get", nil); appsAfter != appsBefore || !strings.Contains(appsAfter, "appq7Wd") {
		t.Fatalf("apps after reopen:\n%s\nbefore:\n%s", appsAfter, appsBefore)
	}
	for _, d := range []struct {
		dir string
		key []byte
	}{{p.dirA, p.keyA}, {p.dirB, p.keyB}} {
		assertSealed(t, d.dir, d.key)
		assertNoPlain(t, d.dir, p.secrets)
	}
	// The sealed base names are unique (the name is what is authenticated).
	seen := map[string]bool{checkFile: true, "admin.key": true, "cluster_ssh": true, "recovery.key": true, "join.key": true, "join_ssh": true,
		"device.key": true, "accesses.json": true, "networks.json": true, "routing.json": true, "apps.json": true}
	for _, rel := range legacyDataFiles() {
		if seen[filepath.Base(rel)] {
			t.Fatalf("sealed base name %s used twice", filepath.Base(rel))
		}
		seen[filepath.Base(rel)] = true
	}
}

// Data of an app version with plain data files is sealed at the first
// Open, transparently: the app sees the same state, and no plain copy is
// left. An Open that stops in the middle (a crash) loses nothing: the next
// one finishes.
func TestStorageMigration(t *testing.T) {
	p := populate(t)
	before := snapshot(t, p)
	p.a.Close()
	p.b.Close()
	downgrade(t, p.dirA, p.keyA)
	downgrade(t, p.dirB, p.keyB)
	if raw, _ := os.ReadFile(filepath.Join(p.dirB, "client", "state.json")); !holds(raw, p.secrets[0]) {
		t.Fatal("downgraded state is not plain")
	}
	// The scan would see them: the client name and the router's
	// credential in the records, the host in the server list.
	recs, _ := os.ReadFile(filepath.Join(p.dirA, "admin", "records.json"))
	srvs, _ := os.ReadFile(filepath.Join(p.dirA, "admin", "servers.json"))
	if !holds(recs, "alice-w9Rt") || !holds(recs, p.secrets[1]) || !holds(srvs, "vps-k3Lm") {
		t.Fatal("the scan does not see the plain admin data")
	}

	// Interrupted: the admin app's storage stops after the first data
	// file of the admin directory.
	stop := errors.New("simulated crash")
	sealedSoFar := 0
	migrateHook = func(rel string) error {
		if !strings.HasPrefix(rel, "admin") {
			return nil
		}
		if sealedSoFar++; sealedSoFar > 1 {
			return stop
		}
		return nil
	}
	cfg, _ := json.Marshal(config{BaseDir: p.dirA})
	_, err := Open(string(cfg), p.keyA, nil)
	migrateHook = nil
	var oe struct{ Code, Message string }
	if err == nil || json.Unmarshal([]byte(err.Error()), &oe) != nil || oe.Code != CodeStorage {
		t.Fatalf("interrupted open: %v", err)
	}
	var plain, sealed int
	for _, rel := range legacyDataFiles() {
		raw, err := os.ReadFile(filepath.Join(p.dirA, rel))
		if err != nil {
			continue
		}
		if secret.IsSealed(raw) {
			sealed++
		} else {
			plain++
		}
	}
	if sealed == 0 || plain == 0 {
		t.Fatalf("interrupted migration: %d sealed, %d plain", sealed, plain)
	}

	p.a = openCore(t, p.dirA, p.keyA, p.node, p.agents)
	p.b = openCore(t, p.dirB, p.keyB, p.node, "")
	if after := snapshot(t, p); after != before {
		t.Fatalf("after migration:\n%s\nbefore:\n%s", after, before)
	}
	// Writes work on the migrated storage.
	p.a.must("client.add", map[string]any{"name": "bob"}, nil)
	p.b.must("profile.refresh", nil, nil)
	for _, d := range []struct {
		dir string
		key []byte
	}{{p.dirA, p.keyA}, {p.dirB, p.keyB}} {
		assertSealed(t, d.dir, d.key)
		assertNoPlain(t, d.dir, p.secrets)
	}
	// Opening again changes nothing (the current format already).
	raw1, _ := os.ReadFile(filepath.Join(p.a.admin().Home.Dir, "records.json"))
	p.reopen(t)
	if raw2, _ := os.ReadFile(filepath.Join(p.a.admin().Home.Dir, "records.json")); !bytes.Equal(raw1, raw2) {
		t.Fatal("records rewritten by a second open")
	}
}

// A damaged, swapped or planted plain data file is reported as
// storage_corrupt, never taken for "no data": the admin's records are not
// dropped. The ways out: a new invite for the client (profile.accept
// replaces the damaged state), root recovery for the admin
// (cluster.recover sets the damaged home aside, nothing is deleted).
func TestStorageDamage(t *testing.T) {
	p := populate(t)
	recs := filepath.Join(p.a.admin().Home.Dir, "records.json")
	servers := filepath.Join(p.a.admin().Home.Dir, "servers.json")
	good, _ := os.ReadFile(recs)
	goodServers, _ := os.ReadFile(servers)
	restore := func() {
		os.WriteFile(recs, good, 0o600)
		os.WriteFile(servers, goodServers, 0o600)
		p.a.must("cluster.state", nil, nil)
	}

	// Bit flip.
	flipped := bytes.Clone(good)
	flipped[len(flipped)-1] ^= 1
	os.WriteFile(recs, flipped, 0o600)
	msg := p.a.fails("cluster.state", nil, CodeStorageCorrupt)
	p.a.fails("client.list", nil, CodeStorageCorrupt)
	p.a.fails("client.add", map[string]any{"name": "carol"}, CodeStorageCorrupt)
	if !strings.Contains(msg, "records.json") {
		t.Fatalf("message does not name the file: %s", msg)
	}
	if raw, _ := os.ReadFile(recs); !bytes.Equal(raw, flipped) {
		t.Fatal("damaged records were rewritten")
	}
	restore()

	// Swapped: the server list's sealed bytes in place of the records.
	os.WriteFile(recs, goodServers, 0o600)
	p.a.fails("cluster.state", nil, CodeStorageCorrupt)
	restore()

	// Planted in the clear (valid JSON: the records as they were) after
	// the migration: not accepted.
	s, _ := secret.NewSealed(p.keyA)
	plain, err := s.Read(recs)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(recs, plain, 0o600)
	p.a.fails("cluster.state", nil, CodeStorageCorrupt)
	p.a.fails("server.list", nil, CodeStorageCorrupt)
	restore()

	// The client: a damaged state is no "not enrolled".
	state := filepath.Join(accessDir(t, p.b), "state.json")
	st, _ := os.ReadFile(state)
	st[len(st)/2] ^= 0x40
	os.WriteFile(state, st, 0o600)
	p.b.fails("profile.state", nil, CodeStorageCorrupt)
	p.b.fails("vpn.config", nil, CodeStorageCorrupt)
	p.b.fails("profile.refresh", nil, CodeStorageCorrupt)
	env, raw := p.b.call("vpn.start", map[string]any{"mode": "proxy", "socks_listen": "127.0.0.1:0"})
	if env.Error == nil || env.Error.Code != CodeStorageCorrupt {
		t.Fatalf("vpn.start on a damaged state: %s", raw)
	}
	// A damaged device key too: the new invite brings a new one.
	dk := filepath.Join(accessDir(t, p.b), "device.key")
	k, _ := os.ReadFile(dk)
	k[len(k)-1] ^= 1
	os.WriteFile(dk, k, 0o600)
	// The admin re-issues the device's invite (reset); accepting it
	// replaces the damaged state.
	var inv struct {
		Link string `json:"link"`
	}
	p.a.must("device.invite", map[string]any{"device": p.phoneDeviceID, "reset": true}, &inv)
	var ps profileState
	p.b.must("profile.accept", map[string]any{"link": inv.Link}, &ps)
	if ps.Status.State != "active" || ps.DeviceID != p.phoneDeviceID {
		t.Fatalf("after a new invite: %+v", ps)
	}
	p.b.must("profile.state", nil, nil)
	assertSealed(t, p.dirB, p.keyB)

	// The admin: root recovery over a damaged home sets it aside (it
	// would be "already_initialized" otherwise) and starts in a new one.
	os.WriteFile(recs, flipped, 0o600)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // nobody answers there: the recovery fails at the login
	_, end := p.a.runOp("cluster.recover", map[string]any{"host": "127.0.0.1", "port": port, "password": "x"}, 60*time.Second)
	if end.Type != "operation.failed" {
		t.Fatalf("recovery: %s", end.Raw)
	}
	asides, _ := filepath.Glob(p.a.admin().Home.Dir + ".damaged-*")
	if len(asides) != 1 {
		t.Fatalf("set aside: %v", asides)
	}
	if raw, _ := os.ReadFile(filepath.Join(asides[0], "records.json")); !bytes.Equal(raw, flipped) {
		t.Fatal("the damaged records were not kept")
	}
	if raw, _ := os.ReadFile(filepath.Join(asides[0], "servers.json")); !bytes.Equal(raw, goodServers) {
		t.Fatal("the server list was not kept")
	}
	var ci clusterInfo
	p.a.must("cluster.state", nil, &ci)
	if ci.Initialized {
		t.Fatalf("cluster.state after the recovery started: %+v", ci)
	}
	var log []string
	for _, e := range opEvents(p.a.rec.all(), decodeEnd(t, end).ID) {
		log = append(log, string(e.Data))
	}
	if !strings.Contains(strings.Join(log, "\n"), "set aside") {
		t.Fatalf("no log line about the damaged data: %v", log)
	}
	// A healthy network is kept: the recovery goes into a new one next
	// to it, which is an unfinished entry after the failed login (the new
	// keys are kept for a retry) until it is dropped.
	q := populate(t)
	var before clusterInfo
	q.a.must("cluster.state", nil, &before)
	_, end = q.a.runOp("cluster.recover", map[string]any{"host": "127.0.0.1", "port": port, "password": "x"}, 60*time.Second)
	if end.Type != "operation.failed" {
		t.Fatalf("recovery next to a network: %s", end.Raw)
	}
	var nl networkList
	q.a.must("cluster.list", nil, &nl)
	if len(nl.Networks) != 2 || nl.Networks[0].ClusterID != before.ID || nl.Networks[0].State != "ready" ||
		nl.Networks[1].State != "recovering" || !nl.Networks[1].Active {
		t.Fatalf("cluster.list after a failed recovery: %+v", nl)
	}
	q.a.fails("admin.leave", nil, "bad_request")
	q.a.must("admin.leave", map[string]any{"force": true}, nil)
	var after clusterInfo
	if q.a.must("cluster.state", nil, &after); after != before {
		t.Fatalf("cluster.state after dropping the recovery: %+v, want %+v", after, before)
	}
	assertNoPlain(t, p.dirA, p.secrets)
	assertNoPlain(t, p.dirB, p.secrets)
}

// Another key is refused at Open (storage.check), and a storage written
// by a newer format is not touched.
func TestStorageKeyAndFormat(t *testing.T) {
	dir := t.TempDir()
	key := newKey()
	c := openCore(t, dir, key, nil, "")
	c.Close()
	cfg, _ := json.Marshal(config{BaseDir: dir})
	code := func(k []byte) string {
		_, err := Open(string(cfg), k, nil)
		var oe struct{ Code, Message string }
		if err == nil {
			return ""
		}
		json.Unmarshal([]byte(err.Error()), &oe)
		return oe.Code
	}
	if got := code(newKey()); got != CodeWrongStorageKey {
		t.Fatalf("another key: %s", got)
	}
	s, _ := secret.NewSealed(key)
	s.Write(filepath.Join(dir, checkFile), checkValue(storageFormat+1))
	if got := code(key); got != CodeStorage {
		t.Fatalf("newer format: %s", got)
	}
}
