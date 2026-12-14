package sshx

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A cancelled context stops a handshake with a server that never answers
// at once, not at the 30 s connection deadline.
func TestDialCancelDuringHandshake(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close() // silent: never sends an SSH banner
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	port := l.Addr().(*net.TCPAddr).Port
	start := time.Now()
	_, err = Dial(ctx, Target{Host: "127.0.0.1", Port: port, User: "root"}, nil, ssh.InsecureIgnoreHostKey())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("cancel took %s", d)
	}
}
