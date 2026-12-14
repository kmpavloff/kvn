package admin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
