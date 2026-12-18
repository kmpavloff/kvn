package kvncore

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// snapshot3 is what the apps of the storage-v3 fixture show of their
// stored data, without the network.
func snapshot3(t *testing.T, a, b *testCore) string {
	t.Helper()
	var out []string
	for _, c := range []struct {
		core   *testCore
		name   string
		method string
	}{{a, "a", "cluster.state"}, {a, "a", "server.list"}, {a, "a", "admin.list"}, {a, "a", "profile.list"},
		{b, "b", "profile.list"}, {b, "b", "vpn.config"}, {b, "b", "vpn.servers"}} {
		env, raw := c.core.call(c.method, nil)
		if env.Error != nil {
			t.Fatalf("%s: %s", c.method, raw)
		}
		out = append(out, c.name+" "+c.method+" "+string(env.Result))
	}
	return strings.Join(out, "\n")
}

// TestMakeV3Fixture writes testdata/storage-v3 (KVN_WRITE_V3_FIXTURE=1):
// an admin app with a network, a server, a person with devices and a
// connection of its own through that network, and a client app, written
// by the core of storage format 3 before managed networks (issue #17,
// part 3). It was run once with that core (commit 321578a); the fixture
// must not be written again by a later core.
func TestMakeV3Fixture(t *testing.T) {
	if os.Getenv("KVN_WRITE_V3_FIXTURE") != "1" {
		t.Skip("writes testdata/storage-v3; set KVN_WRITE_V3_FIXTURE=1")
	}
	p := populate(t)
	var own struct {
		Invite struct {
			Link string `json:"link"`
		} `json:"invite"`
	}
	p.a.must("device.add", map[string]any{"client": "alice-w9Rt", "name": "mac", "invite": true}, &own)
	p.a.must("profile.accept", map[string]any{"link": own.Invite.Link}, nil)
	snap := snapshot3(t, p.a, p.b)
	p.a.Close()
	p.b.Close()
	dst := filepath.Join("testdata", "storage-v3")
	if err := os.RemoveAll(dst); err != nil {
		t.Fatal(err)
	}
	for _, d := range [][2]string{{p.dirA, "admin-app"}, {p.dirB, "client-app"}} {
		os.RemoveAll(filepath.Join(d[0], "cache"))
		if err := os.CopyFS(filepath.Join(dst, d[1]), os.DirFS(d[0])); err != nil {
			t.Fatal(err)
		}
	}
	keys := hex.EncodeToString(p.keyA) + "\n" + hex.EncodeToString(p.keyB) + "\n"
	if err := os.WriteFile(filepath.Join(dst, "keys.txt"), []byte(keys), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "snapshot.txt"), []byte(snap), 0o644); err != nil {
		t.Fatal(err)
	}
}
