package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// keyServer is an SSH server that refuses every login and records the
// public keys it was offered.
type keyServer struct {
	port int
	mu   sync.Mutex
	keys [][]byte
}

func startKeyServer(t *testing.T) *keyServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &keyServer{}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.keys = append(s.keys, k.Marshal())
			s.mu.Unlock()
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	return s
}

// offered counts the offers of key k.
func (s *keyServer) offered(k ssh.PublicKey) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, b := range s.keys {
		if bytes.Equal(b, k.Marshal()) {
			n++
		}
	}
	return n
}

// An encrypted --identity key: opened with --identity-passphrase-file for
// server add and admin recover (one passphrase for all hosts), refused
// clearly without one, with a wrong one or in a format that cannot be read;
// the passphrase appears in no output. A plain key needs nothing.
func TestLoginKeyPassphrase(t *testing.T) {
	srv := startKeyServer(t)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rb := make([]byte, 10)
	rand.Read(rb)
	pass := "pp-" + hex.EncodeToString(rb)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	encKey := write("enc", pem.EncodeToMemory(blk))
	plainPub, plainPriv, _ := ed25519.GenerateKey(rand.Reader)
	plainSSHPub, _ := ssh.NewPublicKey(plainPub)
	blk, _ = ssh.MarshalPrivateKey(plainPriv, "")
	plainKey := write("plain", pem.EncodeToMemory(blk))
	pkcs8 := write("pkcs8", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBAA==\n-----END ENCRYPTED PRIVATE KEY-----\n"))
	right := write("right", []byte(pass+"\n"))
	wrong := write("wrong", []byte("wrong-"+pass+"\r\n"))

	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	port := strconv.Itoa(srv.port)
	add := func(extra ...string) []string {
		return append([]string{"server", "add", "--host", "127.0.0.1", "--port", port, "--agent-dir", dir}, extra...)
	}
	recoverHome := t.TempDir()
	for _, c := range []struct {
		name  string
		home  string
		args  []string
		code  int
		msg   string
		offer ssh.PublicKey
	}{
		{"no identity", home, add("--identity-passphrase-file", right), 2, "needs --identity", nil},
		{"recover no identity", recoverHome, []string{"admin", "recover", "--host", "127.0.0.1", "--identity-passphrase-file", right}, 2, "needs --identity", nil},
		{"missing", home, add("--identity", encKey), 1, "protected by a passphrase; type it in a terminal or pass --identity-passphrase-file", nil},
		{"wrong", home, add("--identity", encKey, "--identity-passphrase-file", wrong), 1, "wrong passphrase", nil},
		{"unreadable file", home, add("--identity", encKey, "--identity-passphrase-file", filepath.Join(dir, "none")), 1, "read the key passphrase", nil},
		{"pkcs8", home, add("--identity", pkcs8, "--identity-passphrase-file", right), 1, "encrypted PKCS#8 keys cannot be read", nil},
		{"right", home, add("--identity", encKey, "--identity-passphrase-file", right), 1, "", sshPub},
		{"plain", home, add("--identity", plainKey), 1, "", plainSSHPub},
		{"recover", recoverHome, []string{"admin", "recover", "--host", "127.0.0.1:" + port, "--host", "127.0.0.1:" + port,
			"--identity", encKey, "--identity-passphrase-file", right}, 1, "", sshPub},
		{"recover wrong", recoverHome, []string{"admin", "recover", "--host", "127.0.0.1:" + port,
			"--identity", encKey, "--identity-passphrase-file", wrong}, 1, "wrong passphrase", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := srv.offered(sshPub) + srv.offered(plainSSHPub)
			out, e, code := kvn(t, c.home, "", c.args...)
			t.Logf("%d: %s", code, strings.TrimSpace(e))
			if code != c.code || !strings.Contains(e, c.msg) {
				t.Fatalf("code %d, stderr %q", code, e)
			}
			if strings.Contains(out+e, pass) {
				t.Fatal("passphrase in the output")
			}
			if c.offer != nil {
				if srv.offered(c.offer) == 0 {
					t.Fatal("the key was not offered to the server")
				}
				if strings.Contains(e, "passphrase") {
					t.Fatalf("passphrase complaint: %s", e)
				}
			} else if after := srv.offered(sshPub) + srv.offered(plainSSHPub); after != before {
				t.Fatal("a refused key still reached the server")
			}
		})
	}
}
