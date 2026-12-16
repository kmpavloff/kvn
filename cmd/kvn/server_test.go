package main

import (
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
