package kvncore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"kvn/internal/secret"
	"kvn/internal/state"
)

// files maps the path (relative to dir) of every regular file under dir
// to its bytes.
func files(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(dir, p)
		out[rel] = b
		return nil
	})
	return out
}

// byName groups the files of a directory by base name (the name sealing
// authenticates) to the set of their contents: the same files moved to
// other directories compare equal.
func byName(m map[string][]byte) map[string][]string {
	out := map[string][]string{}
	for p, b := range m {
		n := filepath.Base(p)
		out[n] = append(out[n], string(b))
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

// v2Files are the data of a format 2 directory that the migration moves:
// every file but storage.check and the indexes it adds.
func v2Files(m map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range m {
		switch filepath.Base(p) {
		case checkFile, "accesses.json", "networks.json":
			continue
		}
		out[p] = b
	}
	return out
}

func sameFiles(t *testing.T, what string, want, got map[string][]byte) {
	t.Helper()
	w, g := byName(v2Files(want)), byName(v2Files(got))
	if len(w) != len(g) {
		t.Fatalf("%s: %d file names, want %d (%v)", what, len(g), len(w), keys(g))
	}
	for n, ws := range w {
		gs := g[n]
		if len(gs) != len(ws) {
			t.Fatalf("%s: %s exists %d times, want %d", what, n, len(gs), len(ws))
		}
		for i := range ws {
			if ws[i] != gs[i] {
				t.Fatalf("%s: %s changed", what, n)
			}
		}
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The move from storage format 2 (one access in client/, one admin home in
// admin/) to the lists of format 3 (issue #17) loses nothing and enrolls
// nothing again, also when it is interrupted at any step: the migrated
// access refreshes with the same device key, the migrated home signs with
// the same admin key and holds the same SSH key, and every file is the
// same bytes in its new place.
func TestStorageMigrationLists(t *testing.T) {
	p := populate(t)
	p.b.must("vpn.select", map[string]any{"server": ""}, nil)
	before := snapshot(t, p)
	var ci clusterInfo
	p.a.must("cluster.state", nil, &ci)
	cl, _, _ := p.b.accesses.Active()
	deviceKey, _ := cl.DeviceKeyID()
	sshPub, _ := os.ReadFile(filepath.Join(p.a.admin().Home.Dir, "cluster_ssh.pub"))
	p.a.Close()
	p.b.Close()
	toV2(t, p.dirA, p.keyA)
	toV2(t, p.dirB, p.keyB)
	// The format 2 layout.
	for _, f := range []string{"client/state.json", "client/device.key"} {
		if _, err := os.Stat(filepath.Join(p.dirB, f)); err != nil {
			t.Fatalf("v2 layout: %v", err)
		}
	}
	for _, f := range []string{"admin/admin.key", "admin/cluster_ssh", "admin/records.json", "admin/config.json"} {
		if _, err := os.Stat(filepath.Join(p.dirA, f)); err != nil {
			t.Fatalf("v2 layout: %v", err)
		}
	}
	v2A, v2B := files(t, p.dirA), files(t, p.dirB)

	// Interrupted at each step in turn (index, each move), from the
	// format 2 files: Open fails with "storage", every file is still there
	// exactly once with the same bytes, the format is still 2; the next
	// Open finishes the move.
	for _, c := range []struct {
		dir string
		key []byte
		v2  map[string][]byte
	}{{p.dirA, p.keyA, v2A}, {p.dirB, p.keyB, v2B}} {
		var steps []string
		for n := 1; ; n++ {
			restore(t, c.dir, c.v2)
			calls := 0
			var at string
			migrateHook = func(rel string) error {
				if calls++; calls == n {
					at = rel
					return errors.New("simulated crash")
				}
				return nil
			}
			cfg, _ := json.Marshal(config{BaseDir: c.dir})
			core, err := Open(string(cfg), c.key, nil)
			migrateHook = nil
			if err == nil {
				// No step n: every step was interrupted once.
				core.Close()
				break
			}
			var oe struct{ Code string }
			if json.Unmarshal([]byte(err.Error()), &oe) != nil || oe.Code != CodeStorage {
				t.Fatalf("interrupted open: %v", err)
			}
			steps = append(steps, at)
			sameFiles(t, fmt.Sprintf("interrupted before %s", at), c.v2, files(t, c.dir))
			s, _ := secret.NewSealed(c.key)
			if v, _ := s.Read(filepath.Join(c.dir, checkFile)); string(v) != string(checkValue(formatDataSealed)) {
				t.Fatalf("format after an interruption: %q", v)
			}
			core, err = Open(string(cfg), c.key, nil)
			if err != nil {
				t.Fatalf("open after an interruption before %s: %v", at, err)
			}
			core.Close()
			sameFiles(t, fmt.Sprintf("finished after an interruption before %s", at), c.v2, files(t, c.dir))
			if v, _ := s.Read(filepath.Join(c.dir, checkFile)); string(v) != string(checkValue(storageFormat)) {
				t.Fatalf("format after the finished move: %q", v)
			}
		}
		if len(steps) < 2 {
			t.Fatalf("%s: only steps %v", c.dir, steps)
		}
		t.Logf("%s: interrupted before each of %v", filepath.Base(c.dir), steps)
		// The rest goes on from a move interrupted at its last step.
		restore(t, c.dir, c.v2)
		n := len(steps)
		calls := 0
		migrateHook = func(string) error {
			if calls++; calls == n {
				return errors.New("simulated crash")
			}
			return nil
		}
		cfg, _ := json.Marshal(config{BaseDir: c.dir})
		if _, err := Open(string(cfg), c.key, nil); err == nil {
			t.Fatal("the last step did not fail")
		}
		migrateHook = nil
	}

	for _, c := range []struct {
		dir string
		key []byte
	}{{p.dirA, p.keyA}, {p.dirB, p.keyB}} {
		cfg, _ := json.Marshal(config{BaseDir: c.dir})
		core, err := Open(string(cfg), c.key, nil)
		if err != nil {
			t.Fatal(err)
		}
		core.Close()
	}
	sameFiles(t, "admin app", v2A, files(t, p.dirA))
	sameFiles(t, "client app", v2B, files(t, p.dirB))
	p.a = openCore(t, p.dirA, p.keyA, p.node, p.agents)
	p.b = openCore(t, p.dirB, p.keyB, p.node, "")
	if after := snapshot(t, p); after != before {
		t.Fatalf("after migration:\n%s\nbefore:\n%s", after, before)
	}
	for _, d := range []string{"admin", "admin.takeover"} {
		if _, err := os.Stat(filepath.Join(p.dirA, d)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", d, err)
		}
	}
	for _, f := range []string{"state.json", "device.key"} {
		if _, err := os.Stat(filepath.Join(p.dirB, "client", f)); !os.IsNotExist(err) {
			t.Fatalf("client/%s left behind: %v", f, err)
		}
	}

	// The same keys, and they work: the node accepts the device's signed
	// refresh and the admin's signed record.
	var ci2 clusterInfo
	p.a.must("cluster.state", nil, &ci2)
	if ci2.AdminKey != ci.AdminKey || ci2.ID != ci.ID || !ci2.Root {
		t.Fatalf("cluster after migration: %+v, before %+v", ci2, ci)
	}
	if pub, _ := os.ReadFile(filepath.Join(p.a.admin().Home.Dir, "cluster_ssh.pub")); !bytes.Equal(pub, sshPub) {
		t.Fatal("cluster SSH key changed")
	}
	if _, pub, err := p.a.admin().Home.ClusterSSH(); err != nil || !bytes.Equal(bytes.TrimSpace(pub), bytes.TrimSpace(sshPub)) {
		t.Fatalf("cluster SSH key does not open or differs: %v", err)
	}
	p.a.must("client.add", map[string]any{"name": "bob"}, nil)
	cl, _, _ = p.b.accesses.Active()
	if k, _ := cl.DeviceKeyID(); k != deviceKey {
		t.Fatalf("device key %s, was %s", k, deviceKey)
	}
	var ps profileState
	p.b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "active" || ps.DeviceID != p.phoneDeviceID {
		t.Fatalf("refresh after migration: %+v", ps)
	}
	var l accessList
	if p.b.must("profile.list", nil, &l); len(l.Accesses) != 1 || !l.Accesses[0].Active {
		t.Fatalf("list after migration: %+v", l)
	}
	assertSealed(t, p.dirA, p.keyA)
	assertSealed(t, p.dirB, p.keyB)
	assertNoPlain(t, p.dirA, p.secrets)
	assertNoPlain(t, p.dirB, p.secrets)
}

// restore makes dir hold exactly the files of m.
func restore(t *testing.T, dir string, m map[string][]byte) {
	t.Helper()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	for rel, b := range m {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A takeover interrupted between its two renames in format 2 (the old home
// set aside, the new one still in admin.takeover) is continued after the
// move: the new home is next to the network's directory, where Takeover
// looks for it.
func TestStorageMigrationTakeover(t *testing.T) {
	dir, key := t.TempDir(), newKey()
	c := openCore(t, dir, key, nil, agentDir(t))
	c.must("cluster.create", map[string]any{"name": "fam"}, nil)
	var ci clusterInfo
	c.must("cluster.state", nil, &ci)
	home := c.admin().Home.Dir
	c.Close()
	toV2(t, dir, key)
	// As Takeover leaves it after setting the old home aside: admin/ gone,
	// admin.takeover/ the finished new home.
	if err := os.Rename(filepath.Join(dir, "admin"), filepath.Join(dir, "admin.takeover")); err != nil {
		t.Fatal(err)
	}
	want := files(t, filepath.Join(dir, "admin.takeover"))

	c = openCore(t, dir, key, nil, agentDir(t))
	if c.admin().Home.Dir == home {
		t.Log("same network ID as before (not required)")
	}
	got := files(t, c.admin().Home.Dir+".takeover")
	if len(got) != len(want) {
		t.Fatalf("takeover home: %v, want %v", keys(got), keys(want))
	}
	for k, v := range want {
		if !bytes.Equal(got[k], v) {
			t.Fatalf("%s changed", k)
		}
	}
	if _, err := os.Stat(c.admin().Home.Dir); !os.IsNotExist(err) {
		t.Fatalf("the network's home exists: %v", err)
	}
	// CheckTakeover sees the finished takeover waiting to be swapped in.
	if err := c.admin().CheckTakeover(); err != nil {
		t.Fatalf("takeover cannot be continued: %v", err)
	}
	_, end := c.runOp("cluster.takeover", nil, 30*time.Second)
	if end.Type != "operation.done" {
		t.Fatalf("continued takeover: %s", end.Raw)
	}
	var after clusterInfo
	c.must("cluster.state", nil, &after)
	if !after.Initialized || after.ID != ci.ID || !strings.HasPrefix(filepath.Base(c.admin().Home.Dir), "n-") {
		t.Fatalf("after the continued takeover: %+v", after)
	}
}

// testdata/storage-v2 was written by the core of storage format 2 (before
// issue #17: populate, then vpn.select, in TestMakeV2Fixture of that
// version): an admin app and a client app, their storage keys and what
// they showed (snapshot). This core moves them to format 3 and shows the
// same, with the same keys; interrupted moves are covered by
// TestStorageMigrationLists.
func TestStorageV2Written(t *testing.T) {
	src := filepath.Join("testdata", "storage-v2")
	raw, err := os.ReadFile(filepath.Join(src, "keys.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ks := strings.Fields(string(raw))
	keyA, _ := hex.DecodeString(ks[0])
	keyB, _ := hex.DecodeString(ks[1])
	want, _ := os.ReadFile(filepath.Join(src, "snapshot.txt"))
	p := &populated{keyA: keyA, keyB: keyB}
	p.dirA, p.dirB = filepath.Join(t.TempDir(), "admin-app"), filepath.Join(t.TempDir(), "client-app")
	for _, d := range [][2]string{{"admin-app", p.dirA}, {"client-app", p.dirB}} {
		if err := os.CopyFS(d[1], os.DirFS(filepath.Join(src, d[0]))); err != nil {
			t.Fatal(err)
		}
	}
	v2A, v2B := files(t, p.dirA), files(t, p.dirB)
	s, _ := secret.NewSealed(keyB)
	seed, err := s.Read(filepath.Join(p.dirB, "client", "device.key"))
	if err != nil {
		t.Fatal(err)
	}
	wantKey := string(state.KeyIDOf(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)))

	p.a = openCore(t, p.dirA, keyA, nil, "")
	p.b = openCore(t, p.dirB, keyB, nil, "")
	sameFiles(t, "admin app", v2A, files(t, p.dirA))
	sameFiles(t, "client app", v2B, files(t, p.dirB))
	if got := snapshot(t, p); got != string(want) {
		t.Fatalf("after the move:\n%s\nwritten by format 2:\n%s", got, want)
	}
	cl, _, err := p.b.accesses.Active()
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := cl.DeviceKeyID(); k != wantKey {
		t.Fatalf("device key %s, want %s", k, wantKey)
	}
	priv, err := p.a.admin().Home.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	var ci clusterInfo
	p.a.must("cluster.state", nil, &ci)
	if string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) != ci.ID || ci.AdminKey != ci.ID {
		t.Fatalf("admin key: %+v", ci)
	}
	if _, pub, err := p.a.admin().Home.ClusterSSH(); err != nil || !bytes.Equal(bytes.TrimSpace(pub), bytes.TrimSpace(v2A[filepath.Join("admin", "cluster_ssh.pub")])) {
		t.Fatalf("cluster SSH key: %v", err)
	}
	assertSealed(t, p.dirA, keyA)
	assertSealed(t, p.dirB, keyB)
}
