package admin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kvn/internal/secret"
	"kvn/internal/state"
)

func TestHome(t *testing.T) {
	h := &Home{Dir: filepath.Join(t.TempDir(), "kvn")}
	if _, err := h.Replica(); err != ErrNotInitialized {
		t.Fatalf("uninitialized: %v", err)
	}
	cfg, err := h.Init("test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Init("again"); err == nil {
		t.Fatal("re-init overwrote the admin key")
	}
	if fi, _ := os.Stat(h.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("home mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(h.Dir)
	for _, e := range entries {
		fi, _ := e.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), fi.Mode())
		}
	}
	priv, err := h.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClusterID != string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) {
		t.Fatal("cluster id does not match admin key")
	}
	if _, _, err := h.ClusterSSH(); err != nil {
		t.Fatal(err)
	}

	rep, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(rep, priv, "client", "c-1", map[string]string{"name": "a"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(rep, priv, "client", "c-2", nil, true); err != nil {
		t.Fatal(err)
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	rep2, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep2.Digest()) != 2 {
		t.Fatalf("reloaded %d records", len(rep2.Digest()))
	}
	// A record signed later sorts after the reloaded ones (HLC observed).
	r3, _ := Sign(rep2, priv, "client", "c-1", map[string]string{"name": "b"}, false)
	if old, _ := rep.Get("client", "c-1"); r3.Version.Compare(old.Version) <= 0 {
		t.Fatal("clock did not advance past stored records")
	}

	if err := h.PutServer(Server{Name: "b", Host: "h2"}); err != nil {
		t.Fatal(err)
	}
	h.PutServer(Server{Name: "a", Host: "h1"})
	h.PutServer(Server{Name: "b", Host: "h3"})
	list, _ := h.Servers()
	if len(list) != 2 || list[0].Name != "a" || list[1].Host != "h3" {
		t.Fatalf("servers = %+v", list)
	}
	h.RemoveServer("a")
	if list, _ := h.Servers(); len(list) != 1 {
		t.Fatalf("after remove: %+v", list)
	}
}

func TestRecoveryHome(t *testing.T) {
	h := &Home{Dir: filepath.Join(t.TempDir(), "kvn")}
	priv, signer, line, err := h.PrepareRecovery()
	if err != nil {
		t.Fatal(err)
	}
	if h.Initialized() {
		t.Fatal("home initialized before the recovery completed")
	}
	// An interrupted recovery reuses the same keys.
	priv2, signer2, line2, err := h.PrepareRecovery()
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Equal(priv2) || string(line) != string(line2) || string(signer.PublicKey().Marshal()) != string(signer2.PublicKey().Marshal()) {
		t.Fatal("keys changed on retry")
	}
	// The recovery key is the root key of the new cluster.
	rootPub := priv.Public().(ed25519.PublicKey)
	cid := string(state.KeyIDOf(rootPub))
	rep := state.NewReplica(rootPub)
	if _, err := Sign(rep, priv, "client", "c-1", map[string]string{"name": "a"}, false); err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := h.CompleteRecovery(Config{ClusterName: "x", ClusterID: string(state.KeyIDOf(otherPub))}, nil, state.NewReplica(otherPub)); err == nil {
		t.Fatal("cluster of another root key accepted")
	}
	if err := h.CompleteRecovery(Config{ClusterName: "x", ClusterID: cid}, []Server{{Name: "s"}}, rep); err != nil {
		t.Fatal(err)
	}
	if !h.Initialized() {
		t.Fatal("not initialized after recovery")
	}
	if k, _ := h.AdminKey(); !k.Equal(priv) {
		t.Fatal("admin key is not the recovery key")
	}
	if r, _ := h.RootKey(); !r.Equal(rootPub) {
		t.Fatal("root key is not the admin key")
	}
	rep2, err := h.Replica()
	if err != nil || rep2.ClusterID() != cid || len(rep2.Digest()) != 1 {
		t.Fatalf("replica: %v", err)
	}
	if _, _, _, err := h.PrepareRecovery(); err == nil {
		t.Fatal("recovery into an initialized home")
	}
	entries, _ := os.ReadDir(h.Dir)
	for _, e := range entries {
		fi, _ := e.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), fi.Mode())
		}
	}
}

// With a sealed secret store the private keys are encrypted on disk; the
// home works with the same key and fails with another one, also through
// a root recovery (whose key is re-sealed under the admin key's name).
func TestHomeSealed(t *testing.T) {
	key := make([]byte, secret.KeySize)
	rand.Read(key)
	sealed, _ := secret.NewSealed(key)
	dir := filepath.Join(t.TempDir(), "kvn")
	h := &Home{Dir: dir, Secrets: sealed}
	if _, err := h.Init("x"); err != nil {
		t.Fatal(err)
	}
	priv, err := h.AdminKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := h.ClusterSSH()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, fileAdminKey))
	if bytes.Contains(raw, priv.Seed()) {
		t.Fatal("admin key stored in the clear")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, fileClusterSSH)); bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("cluster SSH key stored in the clear")
	}
	if _, err := (&Home{Dir: dir}).AdminKey(); err == nil {
		t.Fatal("sealed admin key read as plain")
	}
	again := &Home{Dir: dir, Secrets: sealed}
	if k, err := again.AdminKey(); err != nil || !k.Equal(priv) {
		t.Fatalf("reopen: %v", err)
	}
	if s2, _, err := again.ClusterSSH(); err != nil || !bytes.Equal(s2.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
		t.Fatalf("reopen ssh: %v", err)
	}
	other := make([]byte, secret.KeySize)
	rand.Read(other)
	wrong, _ := secret.NewSealed(other)
	if _, err := (&Home{Dir: dir, Secrets: wrong}).AdminKey(); !errors.Is(err, secret.ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}

	r := &Home{Dir: filepath.Join(t.TempDir(), "rec"), Secrets: sealed}
	rpriv, _, _, err := r.PrepareRecovery()
	if err != nil {
		t.Fatal(err)
	}
	rpub := rpriv.Public().(ed25519.PublicKey)
	if err := r.CompleteRecovery(Config{ClusterName: "x", ClusterID: string(state.KeyIDOf(rpub))}, nil, state.NewReplica(rpub)); err != nil {
		t.Fatal(err)
	}
	if k, err := r.AdminKey(); err != nil || !k.Equal(rpriv) {
		t.Fatalf("admin key after sealed recovery: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, fileRecoveryKey)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recovery key left behind")
	}
}

// With a sealed data store the configuration, servers, records and
// recovery state are encrypted on disk; a damaged, swapped or plain file
// is ErrCorrupt (never "empty"), and Check finds it.
func TestHomeSealedData(t *testing.T) {
	key := make([]byte, secret.KeySize)
	rand.Read(key)
	sealed, _ := secret.NewSealed(key)
	dir := filepath.Join(t.TempDir(), "kvn")
	h := &Home{Dir: dir, Secrets: sealed, Data: sealed}
	if _, err := h.Init("fam-p4Vb"); err != nil {
		t.Fatal(err)
	}
	priv, _ := h.AdminKey()
	if err := h.PutServer(Server{Name: "vps1", Host: "host-z8Qe.example", SSHPort: 22, NodeID: "n1"}); err != nil {
		t.Fatal(err)
	}
	rep, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(rep, priv, "client", "c-1", map[string]string{"name": "carol-m2Kd"}, false); err != nil {
		t.Fatal(err)
	}
	if err := h.SaveReplica(rep); err != nil {
		t.Fatal(err)
	}
	if err := h.SaveRecoveryState(map[string]string{"old_cluster_id": "old-r5Tn"}); err != nil {
		t.Fatal(err)
	}
	if err := h.SavePairings([]map[string]string{{"id": "pair-w3Xy"}}); err != nil {
		t.Fatal(err)
	}
	// A pending join exists only in a home not initialized yet; written
	// here directly to check its sealing.
	if err := h.writeJSON(fileJoin, map[string]string{"link": "join-q7Hs"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range DataFiles {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !secret.IsSealed(raw) {
			t.Fatalf("%s not sealed: %v", name, err)
		}
		if json.Valid(raw) {
			t.Fatalf("%s is plain JSON", name)
		}
		for _, s := range []string{"fam-p4Vb", "host-z8Qe", "old-r5Tn", "carol", "pair-w3Xy", "join-q7Hs"} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatalf("%s holds %q in the clear", name, s)
			}
		}
	}
	if err := h.Check(); err != nil {
		t.Fatal(err)
	}
	again := &Home{Dir: dir, Secrets: sealed, Data: sealed}
	if cfg, err := again.Config(); err != nil || cfg.ClusterName != "fam-p4Vb" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
	if s, err := again.Servers(); err != nil || len(s) != 1 || s[0].Host != "host-z8Qe.example" {
		t.Fatalf("servers: %+v %v", s, err)
	}
	if r, err := again.Replica(); err != nil || len(r.Missing(nil)) != len(rep.Missing(nil)) {
		t.Fatalf("records: %v", err)
	}
	// Read as plain (no data store): not taken as JSON.
	if _, err := (&Home{Dir: dir, Secrets: sealed}).Servers(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("sealed servers read as plain: %v", err)
	}

	records := filepath.Join(dir, fileRecords)
	good, _ := os.ReadFile(records)
	srv, _ := os.ReadFile(filepath.Join(dir, fileServers))
	plain, _ := sealed.Read(records)
	flipped := bytes.Clone(good)
	flipped[20] ^= 1
	for name, content := range map[string][]byte{"flipped": flipped, "swapped": srv, "plain": plain, "truncated": good[:10]} {
		os.WriteFile(records, content, 0o600)
		if _, err := again.Replica(); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s records: %v", name, err)
		}
		err := again.Check()
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), fileRecords) || strings.Contains(err.Error(), "carol") {
			t.Fatalf("%s records, check: %v", name, err)
		}
	}
	os.WriteFile(records, good, 0o600)
	// Another key: the keys and the data are damaged for it.
	other := make([]byte, secret.KeySize)
	rand.Read(other)
	wrong, _ := secret.NewSealed(other)
	w := &Home{Dir: dir, Secrets: wrong, Data: wrong}
	if _, err := w.Config(); !errors.Is(err, ErrCorrupt) || !errors.Is(err, secret.ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}
	// A damaged recovery state is an error, not "no recovery".
	os.WriteFile(filepath.Join(dir, fileRecovery), flipped, 0o600)
	var st map[string]any
	if err := again.RecoveryState(&st); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("recovery state: %v", err)
	}

	// Plain homes (the CLI): a file that does not parse is ErrCorrupt too,
	// and the message does not quote it.
	p := &Home{Dir: filepath.Join(t.TempDir(), "plain")}
	if _, err := p.Init("x"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(p.Dir, fileServers), []byte("secret-garbage"), 0o600)
	if _, err := p.Servers(); !errors.Is(err, ErrCorrupt) || strings.Contains(err.Error(), "secret-garbage") {
		t.Fatalf("plain garbage: %v", err)
	}
}

// A join as a second admin: the pending key and state do not make the home
// initialized; CompleteJoin makes it (the key last), with the root key in
// the configuration and no servers, and forgets the pending join. Sealed
// and plain.
func TestHomeJoin(t *testing.T) {
	key := make([]byte, secret.KeySize)
	rand.Read(key)
	sealed, _ := secret.NewSealed(key)
	for name, h := range map[string]*Home{
		"plain":  {Dir: filepath.Join(t.TempDir(), "kvn")},
		"sealed": {Dir: filepath.Join(t.TempDir(), "kvn"), Secrets: sealed, Data: sealed},
	} {
		priv, err := h.StartJoin(map[string]string{"link": "x"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if h.Initialized() || !h.JoinPending() {
			t.Fatalf("%s: a pending join is not a home", name)
		}
		if k, err := h.JoinKey(); err != nil || !k.Equal(priv) {
			t.Fatalf("%s: join key: %v", name, err)
		}
		if err := h.Check(); err != nil {
			t.Fatalf("%s: check: %v", name, err)
		}
		rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
		rootID := string(state.KeyIDOf(rootPub))
		rep := state.NewReplica(rootPub)
		g, _ := rep.SignGrant(rootPriv, priv.Public().(ed25519.PublicKey))
		rep.Apply(g)
		for _, bad := range []Config{
			{ClusterID: rootID}, // no root key
			{ClusterID: "0011223344556677", RootKey: rootPub}, // another cluster
		} {
			if err := h.CompleteJoin(bad, rep); err == nil {
				t.Fatalf("%s: CompleteJoin accepted %+v", name, bad)
			}
		}
		if err := h.CompleteJoin(Config{ClusterName: "fam", ClusterID: rootID, RootKey: rootPub}, rep); err != nil {
			t.Fatal(err)
		}
		if k, err := h.AdminKey(); err != nil || !k.Equal(priv) {
			t.Fatalf("%s: admin key: %v", name, err)
		}
		if r, err := h.RootKey(); err != nil || !r.Equal(rootPub) {
			t.Fatalf("%s: root key: %v", name, err)
		}
		if s, err := h.Servers(); err != nil || len(s) != 0 {
			t.Fatalf("%s: servers %v %v", name, s, err)
		}
		if r, err := h.Replica(); err != nil || r.AdminKey(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) == nil {
			t.Fatalf("%s: records: %v", name, err)
		}
		if h.JoinPending() || h.HasClusterSSH() {
			t.Fatalf("%s: join left behind, or an SSH key", name)
		}
		for _, f := range []string{fileJoin, fileJoinKey} {
			if _, err := os.Stat(filepath.Join(h.Dir, f)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: %s left behind", name, f)
			}
		}
		if _, err := h.StartJoin(nil, false); !errors.Is(err, ErrAlreadyInitialized) {
			t.Fatalf("%s: join into a home: %v", name, err)
		}
	}
}

// A join with the device's own SSH key (a co-owner): the key is pending
// with the join (commented with the admin key ID), cancelled with it, and
// becomes the home's SSH key. Sealed and plain.
func TestHomeJoinSSH(t *testing.T) {
	key := make([]byte, secret.KeySize)
	rand.Read(key)
	sealed, _ := secret.NewSealed(key)
	for name, h := range map[string]*Home{
		"plain":  {Dir: filepath.Join(t.TempDir(), "kvn")},
		"sealed": {Dir: filepath.Join(t.TempDir(), "kvn"), Secrets: sealed, Data: sealed},
	} {
		priv, err := h.StartJoin(map[string]string{"link": "x"}, true)
		if err != nil {
			t.Fatal(err)
		}
		id := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
		line, err := h.JoinSSH()
		if err != nil || !strings.HasSuffix(strings.TrimSpace(string(line)), " kvn-admin-"+id) {
			t.Fatalf("%s: join SSH key %q %v", name, line, err)
		}
		if err := h.Check(); err != nil {
			t.Fatalf("%s: check: %v", name, err)
		}
		if name == "sealed" {
			raw, _ := os.ReadFile(filepath.Join(h.Dir, fileJoinSSH))
			if strings.Contains(string(raw), "PRIVATE KEY") {
				t.Fatalf("%s: the SSH key is not sealed", name)
			}
		}
		// Cancelled: both gone.
		if err := h.CancelJoin(); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{fileJoinSSH, fileJoinSSHPub} {
			if _, err := os.Stat(filepath.Join(h.Dir, f)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: %s left after cancel", name, f)
			}
		}
		priv, _ = h.StartJoin(map[string]string{"link": "x"}, true)
		line, _ = h.JoinSSH()
		rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
		rep := state.NewReplica(rootPub)
		g, _ := rep.SignGrant(rootPriv, priv.Public().(ed25519.PublicKey))
		rep.Apply(g)
		if err := h.CompleteJoin(Config{ClusterName: "fam", ClusterID: string(state.KeyIDOf(rootPub)), RootKey: rootPub}, rep); err != nil {
			t.Fatal(err)
		}
		signer, authorized, err := h.ClusterSSH()
		if err != nil || string(authorized) != string(line) || !h.HasClusterSSH() {
			t.Fatalf("%s: home SSH key %q %v", name, authorized, err)
		}
		pub, _, _, _, _ := ssh.ParseAuthorizedKey(line)
		if string(signer.PublicKey().Marshal()) != string(pub.Marshal()) {
			t.Fatalf("%s: the SSH key does not match its line", name)
		}
		for _, f := range []string{fileJoinSSH, fileJoinSSHPub} {
			if _, err := os.Stat(filepath.Join(h.Dir, f)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: %s left behind", name, f)
			}
		}
	}
}
