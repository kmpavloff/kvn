package kvncore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshServer is an SSH server that refuses every login and records the
// passwords it was offered.
type sshServer struct {
	port      int
	mu        sync.Mutex
	passwords []string
}

func startSSHServer(t *testing.T) *sshServer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &sshServer{}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.passwords = append(s.passwords, string(pw))
			s.mu.Unlock()
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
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

func (s *sshServer) offered() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.passwords...)
}

// The SSH password of server.add and cluster.recover is used for the login
// and appears nowhere else: not in responses, events, operation records,
// error messages or files.
func TestPasswordNeverLeaks(t *testing.T) {
	srv := startSSHServer(t)
	b := make([]byte, 12)
	rand.Read(b)
	password := "pw-" + hex.EncodeToString(b)

	dir := t.TempDir()
	a := openCore(t, filepath.Join(dir, "admin"), newKey(), nil, agentDir(t))
	var seen []string // every response
	call := func(method string, req any) envelope {
		env, raw := a.call(method, req)
		seen = append(seen, raw)
		return env
	}
	if env := call("cluster.create", map[string]any{"name": "x"}); env.Error != nil {
		t.Fatal(env.Error.Message)
	}
	for _, user := range []string{"root", "kvnadmin"} {
		env := call("server.add", map[string]any{"host": "127.0.0.1", "port": srv.port, "user": user, "password": password})
		if env.Error != nil {
			t.Fatal(env.Error.Message)
		}
		var started struct {
			ID string `json:"operation_id"`
		}
		decodeInto(t, env.Result, &started)
		end := a.rec.wait(60*time.Second, func(e event) bool { return opEvent("operation.failed", started.ID)(e) })
		o := decodeEnd(t, end)
		if o.Error.Code != "ssh_auth_failed" {
			t.Fatalf("%s: %s", user, end.Raw)
		}
		t.Logf("%s: %s: %s", user, o.Error.Code, o.Error.Message)
		seen = append(seen, string(call("operation.get", map[string]any{"operation_id": started.ID}).Result))
	}
	seen = append(seen, string(call("operation.list", nil).Result))

	// Recovery logs in the same way (a fresh core: recovery needs an empty
	// home).
	r := openCore(t, filepath.Join(dir, "recover"), newKey(), nil, "")
	env, raw := r.call("cluster.recover", map[string]any{"host": "127.0.0.1", "port": srv.port, "password": password})
	seen = append(seen, raw)
	if env.Error != nil {
		t.Fatal(env.Error.Message)
	}
	var started struct {
		ID string `json:"operation_id"`
	}
	decodeInto(t, env.Result, &started)
	end := r.rec.wait(60*time.Second, func(e event) bool { return opEvent("operation.failed", started.ID)(e) })
	if o := decodeEnd(t, end); o.Error.Code != "ssh_auth_failed" {
		t.Fatalf("recover: %s", end.Raw)
	}

	// The password reached the server (so the test means something)...
	offered := srv.offered()
	if len(offered) < 3 {
		t.Fatalf("server saw %d password attempts", len(offered))
	}
	for _, p := range offered {
		if p != password {
			t.Fatalf("server got another password: %q", p)
		}
	}
	// ... and nothing else.
	for _, e := range append(a.rec.all(), r.rec.all()...) {
		seen = append(seen, e.Raw)
	}
	for _, s := range seen {
		if strings.Contains(s, password) || strings.Contains(s, password[3:]) {
			t.Fatalf("password leaked: %s", s)
		}
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), password[3:]) {
			t.Fatalf("password written to %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("checked %d responses and events and the files under the core directories", len(seen))
}

func decodeInto(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}
