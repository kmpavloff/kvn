package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func key(t *testing.T) []byte {
	k := make([]byte, KeySize)
	rand.Read(k)
	return k
}

func TestSealedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSealed(key(t))
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(dir, "sub", "admin.key")
	if err := s.Write(p, secret); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, secret) || !bytes.HasPrefix(raw, magic) {
		t.Fatal("file is not encrypted")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	got, err := s.Read(p)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("read back: %q %v", got, err)
	}
	// Two writes of the same data differ (fresh nonce).
	s.Write(p, secret)
	raw2, _ := os.ReadFile(p)
	if bytes.Equal(raw, raw2) {
		t.Fatal("nonce reused")
	}
	if _, err := s.Read(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestSealedWrongKeyTamperAndSwap(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewSealed(key(t))
	a, d := filepath.Join(dir, "admin.key"), filepath.Join(dir, "device.key")
	s.Write(a, []byte("admin secret"))
	s.Write(d, []byte("device secret"))

	other, _ := NewSealed(key(t))
	if _, err := other.Read(a); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}
	// Swapped files: the name is authenticated.
	raw, _ := os.ReadFile(a)
	os.WriteFile(d, raw, 0o600)
	if _, err := s.Read(d); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("swapped file: %v", err)
	}
	// Flipped bit.
	raw[len(raw)-1] ^= 1
	os.WriteFile(a, raw, 0o600)
	if _, err := s.Read(a); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered file: %v", err)
	}
	// A plain file is not taken as sealed.
	os.WriteFile(a, []byte("plain"), 0o600)
	if _, err := s.Read(a); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("plain file: %v", err)
	}
	// Nor is a truncated sealed file.
	os.WriteFile(a, raw[:len(magic)+10], 0o600)
	if _, err := s.Read(a); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("truncated file: %v", err)
	}
	if _, err := NewSealed(make([]byte, 16)); err == nil {
		t.Fatal("short key accepted")
	}
	// The key is copied: changing the caller's slice changes nothing.
	k := key(t)
	s2, _ := NewSealed(k)
	s2.Write(a, []byte("x"))
	k[0] ^= 0xff
	if got, err := s2.Read(a); err != nil || string(got) != "x" {
		t.Fatalf("key not copied: %v", err)
	}
}

func TestPlain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if err := (Plain{}).Write(p, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(p); string(raw) != "v" {
		t.Fatalf("plain file content %q", raw)
	}
	if got, err := (Plain{}).Read(p); err != nil || string(got) != "v" {
		t.Fatal(err)
	}
}

// SealFile turns a plain file into a sealed one with the same content and
// leaves sealed, missing and invalid files alone; running it again (after
// a crash, say) changes nothing.
func TestSealFile(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewSealed(key(t))
	valid := func(b []byte) bool { return strings.HasPrefix(string(b), "{") }
	p := filepath.Join(dir, "records.json")
	plain := []byte(`{"uuid":"6f1c1f0e-1111-2222-3333-444455556666"}`)
	os.WriteFile(p, plain, 0o600)
	if done, err := SealFile(s, p, valid); err != nil || !done {
		t.Fatalf("seal: %v %v", done, err)
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("6f1c1f0e")) || !IsSealed(raw) {
		t.Fatal("still plain after sealing")
	}
	if got, err := s.Read(p); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read back: %q %v", got, err)
	}
	// Again: already sealed, untouched (same bytes, no new nonce).
	if done, err := SealFile(s, p, valid); err != nil || done {
		t.Fatalf("second run: %v %v", done, err)
	}
	if raw2, _ := os.ReadFile(p); !bytes.Equal(raw, raw2) {
		t.Fatal("sealed file rewritten")
	}
	// Missing: nothing to do.
	if done, err := SealFile(s, filepath.Join(dir, "none.json"), valid); err != nil || done {
		t.Fatalf("missing: %v %v", done, err)
	}
	// A plain file that is not valid stays as it is.
	bad := filepath.Join(dir, "state.json")
	os.WriteFile(bad, []byte("garbage"), 0o600)
	if done, err := SealFile(s, bad, valid); err != nil || done {
		t.Fatalf("invalid: %v %v", done, err)
	}
	if raw, _ := os.ReadFile(bad); string(raw) != "garbage" {
		t.Fatalf("invalid file changed: %q", raw)
	}
	// No temporary files are left behind.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
	if err := SyncDir(dir); err != nil {
		t.Fatal(err)
	}
}

// Concurrent writers of one sealed file never leave a file that does not
// open: every read sees one complete write (atomic replace, unique
// temporary names).
func TestSealedConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewSealed(key(t))
	p := filepath.Join(dir, "state.json")
	if err := s.Write(p, []byte("v-start")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				if err := s.Write(p, []byte(strings.Repeat("v", 1+w*i%50))); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			got, err := s.Read(p)
			if err != nil || len(got) == 0 || got[0] != 'v' {
				t.Errorf("read during writes: %q %v", got, err)
				return
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-readerDone
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("files left: %d", len(ents))
	}
}
