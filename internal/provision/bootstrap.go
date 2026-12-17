package provision

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"

	"kvn/internal/sshx"
)

// Bootstrap from a non-root login (docs/ARCHITECTURE.md, section 7): on a
// stock install there is often only a normal user with sudo, root has no
// password and sshd refuses root password login. The provisioner then uses
// sudo once to authorize the cluster key for root (and to allow root key
// login if sshd forbids it), reconnects as root with that key and runs the
// usual steps. All later management uses root and the cluster key.

// ErrRootLoginRejected means the server refused the SSH login as root.
var ErrRootLoginRejected = errors.New("provision: SSH login as root rejected")

// ErrNoSudo means the login user cannot run commands as root via sudo.
var ErrNoSudo = errors.New("provision: user cannot use sudo")

// rootLoginDropIn allows root key login when sshd forbids it. It sorts
// before every other drop-in (sshd uses the first value it reads) and stays
// in place: it says the same as the later hardening drop-in.
const (
	rootLoginDropIn = "/etc/ssh/sshd_config.d/00-kvn-root.conf"
	rootLoginText   = "# Managed by kvn. Root login with a key only.\nPermitRootLogin prohibit-password\n"
)

// sshdIncludeCmd makes sure the main sshd config reads the drop-ins (it does
// on Debian 12 / Ubuntu 22.04+, but be explicit).
const sshdIncludeCmd = `grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config || ` +
	`sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config; mkdir -p /etc/ssh/sshd_config.d`

const sshdReloadCmd = "systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service 2>/dev/null || systemctl restart ssh.service"

// authorizeKeyCmd appends the authorized_keys line to root's
// authorized_keys unless it is already there.
func authorizeKeyCmd(authorizedKey []byte) (string, error) {
	return authorizeKeyCmdAt(rootAuthorizedKeys, authorizedKey)
}

// authorizeKeyCmdAt is authorizeKeyCmd for the file at path. A file whose
// last line has no final newline (some hosters write it so) gets one
// first: else the line would be glued to the hoster's last key, breaking
// both.
func authorizeKeyCmdAt(path string, authorizedKey []byte) (string, error) {
	line := strings.TrimSpace(string(authorizedKey))
	if line == "" || strings.ContainsAny(line, "\n'") {
		return "", errors.New("bad authorized key line")
	}
	f := sshx.Quote(path)
	return `set -e; umask 077; f=` + f + `; d=$(dirname "$f"); mkdir -p "$d"; touch "$f"; ` +
		`chmod 700 "$d"; chmod 600 "$f"; ` +
		`grep -qxF ` + sshx.Quote(line) + ` "$f" || { if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi; ` +
		`echo ` + sshx.Quote(line) + ` >> "$f"; }`, nil
}

// rootKeyLoginAllowed reports whether an effective PermitRootLogin value
// (from "sshd -T") lets root log in with a key without a forced command.
func rootKeyLoginAllowed(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "prohibit-password", "without-password":
		return true
	}
	return false
}

func passwordAuth(pw string) []ssh.AuthMethod {
	return []ssh.AuthMethod{ssh.Password(pw),
		ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range qs {
				ans[i] = pw
			}
			return ans, nil
		})}
}

// rootAuthError explains a rejected root login. It must not include secrets;
// the SSH library error lists only the attempted method names.
func rootAuthError(err error, havePassword, haveKey bool) error {
	if haveKey && !havePassword {
		return failNote(fmt.Errorf("%w (%v): neither the cluster SSH key nor the given key is authorized for root",
			ErrRootLoginRejected, err), "connect.root_key_rejected")
	}
	if havePassword {
		return failNote(fmt.Errorf("%w (%v): root password login may be disabled on the server "+
			"(PermitRootLogin prohibit-password is the default on Debian and Ubuntu) or root may have no password; "+
			"log in as a user with sudo rights instead", ErrRootLoginRejected, err), "connect.root_password_rejected")
	}
	return failNote(fmt.Errorf("%w (%v): the cluster SSH key is not authorized for root and no password was given",
		ErrRootLoginRejected, err), "connect.no_password", "user", "root")
}

// runner runs a remote shell command; *sshx.Client implements it.
type runner interface {
	Run(ctx context.Context, cmd string, stdin io.Reader) (string, error)
}

// sudo runs commands as root through sudo. The password, if any, goes to
// sudo on stdin and never into command text, errors or progress messages.
type sudo struct {
	c        runner
	user     string
	password string
}

// wrap builds the sudo command line for a root shell script. With a
// password, sudo reads it from stdin (-S, no prompt); if sudo does not need
// it (NOPASSWD, cached credentials) it stays unread, so the root shell
// detaches its stdin before running anything. Without a password, sudo
// must not ask for one (-n).
func (s *sudo) wrap(script string) string {
	flags := "-n"
	if s.password != "" {
		flags = "-S -p ''"
	}
	return "sudo " + flags + " sh -c " + sshx.Quote("exec </dev/null; "+script)
}

func (s *sudo) stdin() io.Reader {
	if s.password == "" {
		return nil
	}
	return strings.NewReader(s.password + "\n")
}

// run executes script as root.
func (s *sudo) run(ctx context.Context, script string) (string, error) {
	out, err := s.c.Run(ctx, s.wrap(script), s.stdin())
	return out, s.scrub(err)
}

// scrub is a last line of defence: an error must never carry the password.
func (s *sudo) scrub(err error) error {
	if err == nil || s.password == "" || !strings.Contains(err.Error(), s.password) {
		return err
	}
	hide := func(v string) string { return strings.ReplaceAll(v, s.password, "***") }
	var ee *sshx.ExitError
	if errors.As(err, &ee) && ee.Error() == err.Error() {
		return &sshx.ExitError{Cmd: hide(ee.Cmd), Status: ee.Status, Stderr: hide(ee.Stderr)}
	}
	return errors.New(hide(err.Error()))
}

// check verifies that sudo works for the user and explains why it does not.
func (s *sudo) check(ctx context.Context) error {
	if _, err := s.c.Run(ctx, "command -v sudo >/dev/null 2>&1", nil); err != nil {
		var ee *sshx.ExitError
		if errors.As(err, &ee) {
			return failNote(fmt.Errorf("%w: sudo is not installed on the server; log in as root instead", ErrNoSudo), "root_access.no_sudo")
		}
		return err
	}
	out, err := s.run(ctx, "id -u")
	var ee *sshx.ExitError
	if errors.As(err, &ee) {
		msg := strings.TrimSpace(ee.Stderr)
		low := strings.ToLower(msg)
		switch {
		case s.password == "" && strings.Contains(low, "password is required"):
			return failNote(fmt.Errorf("%w: sudo asks %s for a password, but none was given", ErrNoSudo, s.user),
				"root_access.sudo_password_needed", "user", s.user)
		case strings.Contains(low, "incorrect password") || strings.Contains(low, "no password was provided"):
			return failNote(fmt.Errorf("%w: sudo did not accept the password of %s", ErrNoSudo, s.user),
				"root_access.sudo_password_wrong", "user", s.user)
		}
		return failNote(fmt.Errorf("%w: %s may not run commands as root with sudo: %s", ErrNoSudo, s.user, lastLine(msg)),
			"root_access.sudo_denied", "user", s.user, "detail", lastLine(msg))
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "0" {
		return failNote(fmt.Errorf("%w: sudo did not give root (uid %q)", ErrNoSudo, strings.TrimSpace(out)), "root_access.sudo_not_root")
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

// permitRootKeyLogin makes sure sshd accepts root key login. It returns a
// function that undoes its change (nil if nothing was changed).
func permitRootKeyLogin(ctx context.Context, s *sudo) (revert func(), err error) {
	effective := func() (string, error) {
		out, err := s.run(ctx, `sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2}'`)
		if err != nil {
			return "", err
		}
		v := strings.TrimSpace(out)
		if v == "" {
			return "", errors.New("could not read the effective sshd config (sshd -T)")
		}
		return v, nil
	}
	before, err := effective()
	if err != nil {
		return nil, err
	}
	if rootKeyLoginAllowed(before) {
		return nil, nil
	}
	write := sshdIncludeCmd + "; umask 022; printf '%s' " + sshx.Quote(rootLoginText) + " > " + rootLoginDropIn
	if _, err := s.run(ctx, write); err != nil {
		return nil, err
	}
	revert = func() {
		s.run(ctx, "rm -f "+rootLoginDropIn+"; "+sshdReloadCmd+" || true")
	}
	fail := func(cause error) error {
		revert()
		return failNote(fmt.Errorf("could not allow root key login (PermitRootLogin was %s), change reverted: %w", before, cause),
			"root_access.permit_failed", "before", before)
	}
	if _, err := s.run(ctx, "sshd -t"); err != nil {
		return nil, fail(err)
	}
	if _, err := s.run(ctx, sshdReloadCmd); err != nil {
		return nil, fail(err)
	}
	after, err := effective()
	if err != nil {
		return nil, fail(err)
	}
	if !rootKeyLoginAllowed(after) {
		return nil, fail(fmt.Errorf("PermitRootLogin is still %s; /etc/ssh/sshd_config may set it before its Include line", after))
	}
	return revert, nil
}
