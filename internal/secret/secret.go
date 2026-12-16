// Package secret stores files that must not lie in the clear: as plain
// 0600 files (the CLI) or sealed with a key the platform keeps in its key
// store (the app: Keychain on Apple, Keystore on Android; docs/M2.md,
// section 5). The app seals both its private keys and its data files (the
// cluster records, the device's profile: they hold VLESS credentials).
//
// Sealing is envelope encryption: the platform holds a 32-byte key and
// hands it to the core; every file is encrypted with XChaCha20-Poly1305
// (golang.org/x/crypto) under a fresh random 24-byte nonce. The format
// version (the file's magic and a prefix of the associated data) and the
// file's base name are authenticated, so sealed files cannot be swapped
// for one another (an admin key for a device key, the records for the
// server list) without failing to open. Base names must therefore be
// unique among the files sealed with one key. What sealing does not stop
// is putting back an older sealed copy of the same file (rollback).
package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize is the size of a sealing key.
const KeySize = chacha20poly1305.KeySize

// Store reads and writes secret files. Paths are ordinary file paths; a
// missing file reads as an error satisfying errors.Is(err, os.ErrNotExist).
type Store interface {
	Read(path string) ([]byte, error)
	// Write replaces the file atomically with mode 0600.
	Write(path string, data []byte) error
}

// ErrDecrypt means a sealed file does not open with the given key: the key
// is wrong or the file was changed.
var ErrDecrypt = errors.New("secret: cannot decrypt (wrong storage key or corrupt file)")

// ErrNotSealed means a file read through a Sealed store is not sealed (a
// plain file, or garbage).
var ErrNotSealed = errors.New("secret: not a sealed file")

// Plain stores files as they are.
type Plain struct{}

func (Plain) Read(path string) ([]byte, error) { return os.ReadFile(path) }

func (Plain) Write(path string, data []byte) error { return WriteFile(path, data) }

// magic starts every sealed file (format version 1).
var magic = []byte("KVNSEAL1")

// Sealed encrypts files with a platform-held key.
type Sealed struct {
	key []byte
}

// NewSealed returns a store sealing with key (KeySize bytes). The key is
// copied.
func NewSealed(key []byte) (*Sealed, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secret: storage key must be %d bytes, got %d", KeySize, len(key))
	}
	return &Sealed{key: bytes.Clone(key)}, nil
}

func aad(path string) []byte { return append([]byte("kvn-secret-v1\x00"), filepath.Base(path)...) }

// Seal encrypts data for the file name of path.
func (s *Sealed) Seal(path string, data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(magic)+aead.NonceSize(), len(magic)+aead.NonceSize()+len(data)+aead.Overhead())
	copy(out, magic)
	if _, err := rand.Read(out[len(magic):]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[len(magic):], data, aad(path)), nil
}

// IsSealed reports whether b looks like a sealed file (magic and room for
// a nonce and a tag); it says nothing about whether it opens.
func IsSealed(b []byte) bool {
	return bytes.HasPrefix(b, magic) && len(b) >= len(magic)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead
}

// Open decrypts what Seal produced for the file name of path.
func (s *Sealed) Open(path string, sealed []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return nil, err
	}
	if !IsSealed(sealed) {
		return nil, fmt.Errorf("%w: %s", ErrNotSealed, filepath.Base(path))
	}
	nonce := sealed[len(magic) : len(magic)+aead.NonceSize()]
	data, err := aead.Open(nil, nonce, sealed[len(magic)+aead.NonceSize():], aad(path))
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrDecrypt, filepath.Base(path))
	}
	return data, nil
}

func (s *Sealed) Read(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return s.Open(path, b)
}

func (s *Sealed) Write(path string, data []byte) error {
	b, err := s.Seal(path, data)
	if err != nil {
		return err
	}
	return WriteFile(path, b)
}

// WriteFile writes path atomically (temporary file in the same directory,
// fsync, rename) with mode 0600, creating the directory with mode 0700.
func WriteFile(path string, data []byte) error {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SyncDir flushes a directory, making renames in it durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// SealFile rewrites a plain file at path sealed with s, atomically (a
// crash leaves either the plain or the sealed file, never neither), and
// checks that the sealed file opens to the same bytes. A missing file, a
// file that is sealed already and a plain file that valid rejects (it is
// left as it is, to be reported as damaged when read) are not rewritten;
// sealed reports whether the file was rewritten.
func SealFile(s *Sealed, path string, valid func([]byte) bool) (sealed bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if IsSealed(raw) || (valid != nil && !valid(raw)) {
		return false, nil
	}
	if err := s.Write(path, raw); err != nil {
		return false, err
	}
	back, err := s.Read(path)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(back, raw) {
		return false, fmt.Errorf("secret: %s reads back different after sealing", filepath.Base(path))
	}
	return true, nil
}
