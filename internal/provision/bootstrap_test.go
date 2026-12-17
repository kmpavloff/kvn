package provision

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kvn/internal/sshx"
)

// fakeRunner records commands and their stdin, and answers by matching a
// substring of the command.
type fakeRunner struct {
	cmds   []string
	stdins []string
	answer func(cmd, stdin string) (string, error)
}

func (f *fakeRunner) Run(_ context.Context, cmd string, stdin io.Reader) (string, error) {
	in := ""
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		in = string(b)
	}
	f.cmds = append(f.cmds, cmd)
	f.stdins = append(f.stdins, in)
	return f.answer(cmd, in)
}

const secret = "s3cr3t-Pass"

func exitErr(cmd, stderr string) error {
	return &sshx.ExitError{Cmd: cmd, Status: 1, Stderr: stderr}
}

func TestSudoPasswordOnlyOnStdin(t *testing.T) {
	f := &fakeRunner{answer: func(cmd, stdin string) (string, error) {
		if strings.Contains(cmd, "id -u") {
			return "0\n", nil
		}
		return "", nil
	}}
	s := &sudo{c: f, user: "admin", password: secret}
	if err := s.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.run(context.Background(), "echo hi"); err != nil {
		t.Fatal(err)
	}
	for i, c := range f.cmds {
		if strings.Contains(c, secret) {
			t.Fatalf("password in command text: %q", c)
		}
		if strings.HasPrefix(c, "sudo ") {
			if !strings.HasPrefix(c, "sudo -S -p '' sh -c ") || !strings.Contains(c, "exec </dev/null; ") {
				t.Errorf("unexpected sudo command %q", c)
			}
			if f.stdins[i] != secret+"\n" {
				t.Errorf("stdin = %q, want the password line", f.stdins[i])
			}
		} else if f.stdins[i] != "" {
			t.Errorf("non-sudo command %q got stdin", c)
		}
	}
}

func TestSudoWithoutPassword(t *testing.T) {
	f := &fakeRunner{answer: func(cmd, stdin string) (string, error) {
		if strings.Contains(cmd, "id -u") {
			return "0\n", nil
		}
		return "", nil
	}}
	s := &sudo{c: f, user: "admin"}
	if err := s.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := f.cmds[len(f.cmds)-1]
	if !strings.HasPrefix(last, "sudo -n sh -c ") || f.stdins[len(f.stdins)-1] != "" {
		t.Fatalf("passwordless sudo: %q stdin %q", last, f.stdins[len(f.stdins)-1])
	}
}

func TestSudoCheckErrors(t *testing.T) {
	for _, c := range []struct {
		name, password string
		answer         func(cmd, stdin string) (string, error)
		want           string
	}{
		{"no sudo", secret, func(cmd, _ string) (string, error) {
			if strings.HasPrefix(cmd, "command -v sudo") {
				return "", exitErr(cmd, "")
			}
			return "", nil
		}, "sudo is not installed"},
		{"not in sudoers", secret, func(cmd, _ string) (string, error) {
			if strings.HasPrefix(cmd, "sudo") {
				return "", exitErr(cmd, "admin is not in the sudoers file.\n")
			}
			return "", nil
		}, "admin may not run commands as root with sudo: admin is not in the sudoers file."},
		{"wrong password", secret, func(cmd, _ string) (string, error) {
			if strings.HasPrefix(cmd, "sudo") {
				return "", exitErr(cmd, "Sorry, try again.\nsudo: 3 incorrect password attempts\n")
			}
			return "", nil
		}, "did not accept the password"},
		{"password needed", "", func(cmd, _ string) (string, error) {
			if strings.HasPrefix(cmd, "sudo") {
				return "", exitErr(cmd, "sudo: a password is required\n")
			}
			return "", nil
		}, "asks admin for a password, but none was given"},
		{"echoed secret", secret, func(cmd, stdin string) (string, error) {
			if strings.HasPrefix(cmd, "sudo") {
				return "", exitErr(cmd, "weird: "+strings.TrimSpace(stdin))
			}
			return "", nil
		}, "weird: ***"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &sudo{c: &fakeRunner{answer: c.answer}, user: "admin", password: c.password}
			err := s.check(context.Background())
			if !errors.Is(err, ErrNoSudo) {
				t.Fatalf("err = %v, want ErrNoSudo", err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %q, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("password in error: %q", err)
			}
		})
	}
}

func TestPermitRootKeyLogin(t *testing.T) {
	// Already allowed: nothing written.
	f := &fakeRunner{answer: func(cmd, _ string) (string, error) {
		if strings.Contains(cmd, "sshd -T") {
			return "prohibit-password\n", nil
		}
		t.Errorf("unexpected command %q", cmd)
		return "", nil
	}}
	revert, err := permitRootKeyLogin(context.Background(), &sudo{c: f, user: "admin", password: secret})
	if err != nil || revert != nil {
		t.Fatalf("allowed: revert=%v err=%v", revert != nil, err)
	}

	// "no": drop-in written, validated, reloaded.
	value := "no"
	f = &fakeRunner{answer: func(cmd, _ string) (string, error) {
		switch {
		case strings.Contains(cmd, "sshd -T"):
			return value + "\n", nil
		case strings.Contains(cmd, rootLoginDropIn) && strings.Contains(cmd, "printf"):
			value = "without-password"
		}
		return "", nil
	}}
	revert, err = permitRootKeyLogin(context.Background(), &sudo{c: f, user: "admin", password: secret})
	if err != nil || revert == nil {
		t.Fatalf("no: revert=%v err=%v", revert != nil, err)
	}
	joined := strings.Join(f.cmds, "\n")
	for _, want := range []string{"PermitRootLogin prohibit-password", "sshd -t", "systemctl reload ssh.service"} {
		if !strings.Contains(joined, want) {
			t.Errorf("commands lack %q:\n%s", want, joined)
		}
	}

	// sshd -t fails: reverted.
	f = &fakeRunner{answer: func(cmd, _ string) (string, error) {
		switch {
		case strings.Contains(cmd, "sshd -T"):
			return "no\n", nil
		case strings.Contains(cmd, "sshd -t"):
			return "", exitErr("sshd -t", "bad config")
		}
		return "", nil
	}}
	_, err = permitRootKeyLogin(context.Background(), &sudo{c: f, user: "admin"})
	if err == nil || !strings.Contains(err.Error(), "reverted") {
		t.Fatalf("sshd -t failure: %v", err)
	}
	if last := f.cmds[len(f.cmds)-1]; !strings.Contains(last, "rm -f "+rootLoginDropIn) {
		t.Errorf("last command %q does not revert", last)
	}

	// Still "no" after reload (set before Include): reverted.
	f = &fakeRunner{answer: func(cmd, _ string) (string, error) {
		if strings.Contains(cmd, "sshd -T") {
			return "no\n", nil
		}
		return "", nil
	}}
	_, err = permitRootKeyLogin(context.Background(), &sudo{c: f, user: "admin"})
	if err == nil || !strings.Contains(err.Error(), "still no") {
		t.Fatalf("still no: %v", err)
	}
}

func TestRootKeyLoginAllowed(t *testing.T) {
	for v, want := range map[string]bool{
		"yes": true, "prohibit-password": true, "without-password": true, "Prohibit-Password\n": true,
		"no": false, "forced-commands-only": false, "": false,
	} {
		if rootKeyLoginAllowed(v) != want {
			t.Errorf("%q: want %v", v, want)
		}
	}
}

func TestRootAuthError(t *testing.T) {
	base := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey password], no supported methods remain")
	if !sshx.IsAuthError(base) || sshx.IsAuthError(errors.New("connection refused")) || sshx.IsAuthError(nil) {
		t.Fatal("IsAuthError")
	}
	err := rootAuthError(base, true, false)
	if !errors.Is(err, ErrRootLoginRejected) {
		t.Fatal("not ErrRootLoginRejected")
	}
	for _, want := range []string{"root password login may be disabled", "root may have no password", "sudo"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
	if err := rootAuthError(base, false, false); !strings.Contains(err.Error(), "no password was given") {
		t.Errorf("no password: %v", err)
	}
}

func TestAuthorizeKeyCmd(t *testing.T) {
	cmd, err := authorizeKeyCmd([]byte("ssh-ed25519 AAAA kvn\n"))
	if err != nil || !strings.Contains(cmd, `f='/root/.ssh/authorized_keys'`) || !strings.Contains(cmd, `grep -qxF 'ssh-ed25519 AAAA kvn' "$f"`) {
		t.Fatalf("%v %q", err, cmd)
	}
	for _, bad := range []string{"", "a'b", "a\nb"} {
		if _, err := authorizeKeyCmd([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The line is appended as a line of its own, also to a file whose last
// line has no final newline (the hoster's key stays intact), and only
// once.
func TestAuthorizeKeyCmdFile(t *testing.T) {
	_, hoster, _ := sshx.GenerateKey("hoster@console")
	_, kvn, _ := sshx.GenerateKey("kvn-cluster-0123456789abcdef")
	hl, kl := strings.TrimSpace(string(hoster)), strings.TrimSpace(string(kvn))
	for name, content := range map[string]string{
		"no final newline": `from="10.0.0.0/8" ` + hl,
		"final newline":    `from="10.0.0.0/8" ` + hl + "\n",
		"empty":            "",
		"missing":          "-",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ssh", "authorized_keys")
			if content != "-" {
				os.MkdirAll(filepath.Dir(path), 0o700)
				os.WriteFile(path, []byte(content), 0o600)
			}
			cmd, err := authorizeKeyCmdAt(path, kvn)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if out, err := (localShell{}).Run(context.Background(), cmd, nil); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			}
			got, _ := os.ReadFile(path)
			want := kl + "\n"
			if content != "" && content != "-" {
				want = `from="10.0.0.0/8" ` + hl + "\n" + want
			}
			if string(got) != want {
				t.Fatalf("authorized_keys:\n%q\nwant\n%q", got, want)
			}
		})
	}
}
