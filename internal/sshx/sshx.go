// Package sshx is a thin wrapper over golang.org/x/crypto/ssh for running
// commands, uploading files and forwarding TCP connections to a node.
package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Target is an SSH endpoint.
type Target struct {
	Host string
	Port int // default 22
	User string
}

func (t Target) Addr() string {
	p := t.Port
	if p == 0 {
		p = 22
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(p))
}

// Client is a connected SSH session factory.
type Client struct {
	c *ssh.Client
}

// Dial connects with the given auth methods. hostKey must verify the
// server's host key (never ssh.InsecureIgnoreHostKey outside tests).
func Dial(ctx context.Context, t Target, auth []ssh.AuthMethod, hostKey ssh.HostKeyCallback) (*Client, error) {
	cfg := &ssh.ClientConfig{
		User:            t.User,
		Auth:            auth,
		HostKeyCallback: hostKey,
		Timeout:         20 * time.Second,
	}
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", t.Addr())
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	// The handshake does not watch ctx; close the connection if ctx ends
	// first, so that a cancelled caller does not wait for the deadline.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(conn, t.Addr(), cfg)
	if !stop() {
		if err == nil {
			sc.Close()
		}
		conn.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	c := ssh.NewClient(sc, chans, reqs)
	go keepalive(c)
	return &Client{c: c}, nil
}

func keepalive(c *ssh.Client) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for range t.C {
		if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			return
		}
	}
}

func (c *Client) Close() error { return c.c.Close() }

// IsAuthError reports whether a Dial error means the server rejected every
// offered authentication method (as opposed to a network or host key
// failure). x/crypto/ssh has no typed error for this.
func IsAuthError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "ssh: unable to authenticate")
}

// ExitError is a remote command that exited non-zero.
type ExitError struct {
	Cmd    string
	Status int
	Stderr string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if len(msg) > 2000 {
		msg = "…" + msg[len(msg)-2000:]
	}
	return fmt.Sprintf("remote command %q exited %d: %s", e.Cmd, e.Status, msg)
}

// Run executes cmd through the remote shell. stdin may be nil. The command
// text is included in errors, so it must not contain secrets; pass secrets
// on stdin instead.
func (c *Client) Run(ctx context.Context, cmd string, stdin io.Reader) (stdout string, err error) {
	s, err := c.c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	if stdin != nil {
		s.Stdin = stdin
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(cmd) }()
	select {
	case <-ctx.Done():
		s.Signal(ssh.SIGKILL)
		s.Close()
		return out.String(), ctx.Err()
	case err = <-done:
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return out.String(), &ExitError{Cmd: cmd, Status: ee.ExitStatus(), Stderr: errb.String() + out.String()}
	}
	return out.String(), err
}

// Upload writes r to path atomically (temp file + rename) with the given
// octal mode, e.g. "0755".
func (c *Client) Upload(ctx context.Context, path, mode string, r io.Reader) error {
	tmp := path + ".kvn-tmp"
	cmd := fmt.Sprintf("umask 077 && cat > %s && chmod %s %s && mv -f %s %s",
		Quote(tmp), mode, Quote(tmp), Quote(tmp), Quote(path))
	_, err := c.Run(ctx, cmd, r)
	return err
}

// DialContext opens a TCP connection from the node to addr (usually a
// loopback service), tunnelled through SSH.
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		conn, err := c.c.Dial(network, addr)
		ch <- res{conn, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.c, r.err
	}
}

// Quote quotes s for a POSIX shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// GenerateKey creates an Ed25519 SSH key and returns the OpenSSH private
// key PEM and the authorized_keys line.
func GenerateKey(comment string) (privPEM, authorized []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, nil, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	line := bytes.TrimSpace(ssh.MarshalAuthorizedKey(sp))
	if comment != "" {
		line = append(line, ' ')
		line = append(line, comment...)
	}
	return pem.EncodeToMemory(block), line, nil
}

// FixedHostKey accepts only the given host key.
func FixedHostKey(want ssh.PublicKey) ssh.HostKeyCallback {
	return ssh.FixedHostKey(want)
}

// Fingerprint returns the SHA256 fingerprint of a host key.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }
