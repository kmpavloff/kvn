package sshx

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func randomPassphrase(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 10)
	rand.Read(b)
	return []byte("pp-" + hex.EncodeToString(b))
}

func testKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.Signer{"ed25519": ed, "rsa": rk, "ecdsa": ek}
}

func openSSHPEM(t *testing.T, k crypto.PrivateKey, passphrase []byte) []byte {
	t.Helper()
	var b *pem.Block
	var err error
	if passphrase == nil {
		b, err = ssh.MarshalPrivateKey(k, "")
	} else {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", passphrase)
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(b)
}

// legacyPEM is the old OpenSSL encryption ("Proc-Type: 4,ENCRYPTED"), as
// "ssh-keygen -m PEM" wrote it before OpenSSH 7.8.
func legacyPEM(t *testing.T, typ string, der, passphrase []byte, c x509.PEMCipher) []byte {
	t.Helper()
	//lint:ignore SA1019 the test needs keys in the legacy format.
	b, err := x509.EncryptPEMBlock(rand.Reader, typ, der, passphrase, c) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(b)
}

func samePublic(t *testing.T, s ssh.Signer, k crypto.Signer) {
	t.Helper()
	want, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
		t.Fatal("parsed key differs from the generated one")
	}
}

// noSecret fails if an error text holds the passphrase or a piece of the key.
func noSecret(t *testing.T, err error, passphrase, key []byte) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if len(passphrase) > 0 && strings.Contains(msg, string(passphrase)) {
		t.Fatalf("error contains the passphrase: %s", msg)
	}
	for _, line := range strings.Split(string(key), "\n") {
		if len(line) > 16 && !strings.HasPrefix(line, "-----") && strings.Contains(msg, line) {
			t.Fatalf("error contains the key: %s", msg)
		}
	}
}

// Encrypted keys in every format the library decrypts open with the
// right passphrase and fail clearly with a missing or wrong one.
func TestParseLoginKeyEncrypted(t *testing.T) {
	keys := testKeys(t)
	pass := randomPassphrase(t)
	type tc struct {
		name string
		pem  []byte
		key  crypto.Signer
	}
	var cases []tc
	for _, name := range []string{"ed25519", "rsa", "ecdsa"} {
		cases = append(cases, tc{"openssh-" + name, openSSHPEM(t, keys[name], pass), keys[name]})
	}
	rsaDER := x509.MarshalPKCS1PrivateKey(keys["rsa"].(*rsa.PrivateKey))
	ecDER, err := x509.MarshalECPrivateKey(keys["ecdsa"].(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases,
		tc{"pem-rsa-aes256", legacyPEM(t, "RSA PRIVATE KEY", rsaDER, pass, x509.PEMCipherAES256), keys["rsa"]},
		tc{"pem-rsa-aes128", legacyPEM(t, "RSA PRIVATE KEY", rsaDER, pass, x509.PEMCipherAES128), keys["rsa"]},
		tc{"pem-rsa-3des", legacyPEM(t, "RSA PRIVATE KEY", rsaDER, pass, x509.PEMCipher3DES), keys["rsa"]},
		tc{"pem-ec-aes256", legacyPEM(t, "EC PRIVATE KEY", ecDER, pass, x509.PEMCipherAES256), keys["ecdsa"]},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			enc, err := KeyEncrypted(c.pem)
			if err != nil || !enc {
				t.Fatalf("KeyEncrypted = %v, %v", enc, err)
			}
			s, err := ParseLoginKey(c.pem, pass)
			if err != nil {
				t.Fatal(err)
			}
			samePublic(t, s, c.key)

			for _, missing := range [][]byte{nil, {}} {
				_, err = ParseLoginKey(c.pem, missing)
				if !errors.Is(err, ErrPassphraseNeeded) {
					t.Fatalf("no passphrase: %v", err)
				}
			}
			// Many wrong ones for the legacy format, which may not notice
			// some by its padding check alone (OpenSSH checks, slowly).
			n := 40
			if strings.HasPrefix(c.name, "openssh") {
				n = 2
			}
			for i := 0; i < n; i++ {
				wrong := append(randomPassphrase(t), byte('a'+i))
				_, err = ParseLoginKey(c.pem, wrong)
				if !errors.Is(err, ErrWrongPassphrase) {
					t.Fatalf("wrong passphrase: %v", err)
				}
				noSecret(t, err, wrong, c.pem)
				noSecret(t, err, pass, c.pem)
			}
		})
	}
}

// A plain key is unaffected; a stray passphrase does not matter.
func TestParseLoginKeyPlain(t *testing.T) {
	keys := testKeys(t)
	rsaKey := keys["rsa"].(*rsa.PrivateKey)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(keys["ed25519"])
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(keys["ecdsa"].(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		pem  []byte
		key  crypto.Signer
	}{
		{"openssh-ed25519", openSSHPEM(t, keys["ed25519"], nil), keys["ed25519"]},
		{"openssh-rsa", openSSHPEM(t, rsaKey, nil), rsaKey},
		{"pkcs1-rsa", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), rsaKey},
		{"pkcs8-ed25519", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), keys["ed25519"]},
		{"sec1-ecdsa", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}), keys["ecdsa"]},
	} {
		t.Run(c.name, func(t *testing.T) {
			if enc, err := KeyEncrypted(c.pem); err != nil || enc {
				t.Fatalf("KeyEncrypted = %v, %v", enc, err)
			}
			for _, pass := range [][]byte{nil, []byte("ignored")} {
				s, err := ParseLoginKey(c.pem, pass)
				if err != nil {
					t.Fatal(err)
				}
				samePublic(t, s, c.key)
			}
		})
	}
}

// Formats and encryptions the library cannot read fail with
// ErrKeyUnsupported before a passphrase is needed; garbage is invalid.
func TestParseLoginKeyUnsupported(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	pass := randomPassphrase(t)
	enc := openSSHPEM(t, ed, pass)
	block, _ := pem.Decode(enc)
	var h openSSHHeader
	if err := ssh.Unmarshal(block.Bytes[len(openSSHMagic):], &h); err != nil {
		t.Fatal(err)
	}
	rewrite := func(f func(*openSSHHeader)) []byte {
		h2 := h
		f(&h2)
		return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte(openSSHMagic), ssh.Marshal(&h2)...)})
	}
	rounds := ssh.Marshal(&struct {
		Salt   string
		Rounds uint32
	}{"0123456789abcdef", 1 << 20})
	for _, c := range []struct {
		name, pem, want string
		err             error
	}{
		{"pkcs8-encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBAA==\n-----END ENCRYPTED PRIVATE KEY-----\n", "PKCS#8", ErrKeyUnsupported},
		{"openssh-chacha", string(rewrite(func(h *openSSHHeader) { h.CipherName = "chacha20-poly1305@openssh.com" })), "chacha20-poly1305@openssh.com", ErrKeyUnsupported},
		{"openssh-kdf", string(rewrite(func(h *openSSHHeader) { h.KdfName = "scrypt" })), "scrypt", ErrKeyUnsupported},
		{"openssh-rounds", string(rewrite(func(h *openSSHHeader) { h.KdfOpts = string(rounds) })), "bcrypt rounds", ErrKeyUnsupported},
		{"pem-unknown-cipher", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: CAMELLIA-256-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", "CAMELLIA-256-CBC", ErrKeyUnsupported},
		{"dsa", "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n", "DSA PRIVATE KEY", ErrKeyUnsupported},
		{"garbage", "not a key", "", ErrKeyInvalid},
		{"broken-openssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", "", ErrKeyInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range [][]byte{nil, pass} {
				_, err := ParseLoginKey([]byte(c.pem), p)
				if !errors.Is(err, c.err) || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("err = %v", err)
				}
				noSecret(t, err, pass, []byte(c.pem))
			}
		})
	}
}

// Keys written by the real ssh-keygen, when it is installed.
func TestParseLoginKeySSHKeygen(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not found")
	}
	pass := string(randomPassphrase(t))
	dir := t.TempDir()
	for _, c := range []struct {
		name string
		args []string
		err  error
	}{
		{"ed25519", []string{"-t", "ed25519"}, nil},
		{"rsa", []string{"-t", "rsa", "-b", "2048"}, nil},
		{"ecdsa", []string{"-t", "ecdsa"}, nil},
		{"rsa-pem", []string{"-t", "rsa", "-b", "2048", "-m", "PEM"}, nil},
		{"ecdsa-pem", []string{"-t", "ecdsa", "-m", "PEM"}, nil},
		{"rsa-pkcs8", []string{"-t", "rsa", "-b", "2048", "-m", "PKCS8"}, ErrKeyUnsupported},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := filepath.Join(dir, c.name)
			args := append([]string{"-q", "-N", pass, "-C", "", "-f", f}, c.args...)
			if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
				t.Skipf("ssh-keygen %v: %v %s", c.args, err, out)
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			pubText, err := os.ReadFile(f + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			s, err := ParseLoginKey(b, []byte(pass))
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("err = %v", err)
				}
				t.Logf("%s: %v", c.name, err)
				return
			}
			if errors.Is(err, ErrKeyUnsupported) && strings.Contains(err.Error(), "unknown elliptic curve") {
				// LibreSSL (macOS) writes EC keys with explicit curve
				// parameters, which Go cannot read; a wrong passphrase is
				// still told apart.
				t.Logf("%s: %v", c.name, err)
				if _, err := ParseLoginKey(b, []byte(pass+"x")); !errors.Is(err, ErrWrongPassphrase) {
					t.Fatalf("wrong passphrase: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pub, _, _, _, err := ssh.ParseAuthorizedKey(pubText)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub.Marshal(), s.PublicKey().Marshal()) {
				t.Fatal("public key differs")
			}
			if _, err := ParseLoginKey(b, nil); !errors.Is(err, ErrPassphraseNeeded) {
				t.Fatalf("no passphrase: %v", err)
			}
			if _, err := ParseLoginKey(b, []byte(pass+"x")); !errors.Is(err, ErrWrongPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
		})
	}
}
