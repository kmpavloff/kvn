package main

import (
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
)

func TestPeerSyncText(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		p    agentapi.PeerStatus
		want string
	}{
		{agentapi.PeerStatus{LastSync: now.Add(-12 * time.Second), InSync: true}, "in sync, last round 12s ago"},
		{agentapi.PeerStatus{LastSync: now.Add(-3 * time.Minute)}, "not in sync yet, last round 3m ago"},
		{agentapi.PeerStatus{}, "waiting for the first round"},
		{agentapi.PeerStatus{Error: "unreachable: EOF", LastSync: now.Add(-2 * time.Hour)}, "failing (unreachable: EOF); last round 2h ago"},
		{agentapi.PeerStatus{Error: "wrong_cluster: x"}, "failing (wrong_cluster: x); no successful round yet"},
	} {
		if got := peerSyncText(c.p, now); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}

// The server operations' arguments (docs/M3.md, 7): usage errors exit 2,
// an unknown server 1.
func TestServerOpsArgs(t *testing.T) {
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"server", "set", "vps1"}, 2, "--status"},
		{[]string{"server", "set", "vps1", "--status", "paused"}, 2, "status must be"},
		{[]string{"server", "set", "vps1", "--status", "draining"}, 1, `no server "vps1"`},
		{[]string{"server", "remove"}, 2, "server remove NAME"},
		{[]string{"server", "remove", "vps1", "--compromised"}, 1, `no server "vps1"`},
		{[]string{"server", "upgrade"}, 2, "--all"},
		{[]string{"server", "upgrade", "--all", "vps1"}, 2, "--all"},
		{[]string{"admin", "recover"}, 2, "--host is required"},
		{[]string{"admin", "recover", "--host", "a", "--host", "b", "--name", "x"}, 2, "single --host"},
	} {
		_, e, code := kvn(t, home, "", c.args...)
		if code != c.code || !strings.Contains(e, c.msg) {
			t.Errorf("%v: code %d, %q", c.args, code, e)
		}
	}
}
