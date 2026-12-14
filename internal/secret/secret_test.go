package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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
	if _, err := s.Read(a); err == nil {
		t.Fatal("plain file accepted")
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
