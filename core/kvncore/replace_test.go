package kvncore

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
)

// profile.accept over working access: refused without replace
// (already_enrolled) and while this core's VPN runs the device profile
// (vpn_running); with replace the new invite takes over; a refused one
// leaves the access as it was.
func TestProfileAcceptReplace(t *testing.T) {
	node := fakenode.New(t)
	a := openCore(t, filepath.Join(t.TempDir(), "admin"), newKey(), node, agentDir(t))
	a.must("cluster.create", map[string]any{"name": "fam"}, nil)
	if _, end := a.runOp("server.add", map[string]any{"host": "vps.example", "password": "x", "name": "vps1"}, 30*time.Second); end.Type != "operation.done" {
		t.Fatalf("server.add: %s", end.Raw)
	}
	a.must("client.add", map[string]any{"name": "alice"}, nil)
	invite := func(name string) (id, link string) {
		var d struct {
			DeviceID string `json:"device_id"`
			Invite   struct {
				Link string `json:"link"`
			} `json:"invite"`
		}
		a.must("device.add", map[string]any{"client": "alice", "name": name, "invite": true}, &d)
		return d.DeviceID, d.Invite.Link
	}
	phone, link1 := invite("phone")
	tablet, link2 := invite("tablet")
	_, used := invite("used")
	openCore(t, filepath.Join(t.TempDir(), "other"), newKey(), node, "").must("profile.accept", map[string]any{"link": used}, nil)

	b := openCore(t, filepath.Join(t.TempDir(), "client"), newKey(), node, "")
	var ps profileState
	b.must("profile.accept", map[string]any{"link": link1}, &ps)
	if ps.DeviceID != phone || ps.Status.State != "active" {
		t.Fatalf("first accept: %+v", ps)
	}
	is := func(want string) {
		t.Helper()
		var st profileState
		b.must("profile.state", nil, &st)
		if st.DeviceID != want || st.Status.State != "active" {
			t.Fatalf("profile.state: %+v, want %s", st, want)
		}
	}
	b.fails("profile.accept", map[string]any{"link": link2}, "already_enrolled")
	b.fails("profile.accept", map[string]any{"link": link2, "replace": false}, "already_enrolled")
	is(phone)

	var vs vpnState
	b.must("vpn.start", map[string]any{"socks_listen": freeAddr(t), "stats_interval_sec": -1}, &vs)
	b.fails("profile.accept", map[string]any{"link": link2, "replace": true}, "vpn_running")
	is(phone)
	b.must("vpn.stop", nil, nil)

	b.fails("profile.accept", map[string]any{"link": used, "replace": true}, "invite_used")
	is(phone)

	b.must("profile.accept", map[string]any{"link": link2, "replace": true}, &ps)
	if ps.DeviceID != tablet || ps.Status.State != "active" {
		t.Fatalf("replace: %+v", ps)
	}
	is(tablet)
	b.rec.wait(5*time.Second, func(e event) bool {
		var changed struct {
			State profileState `json:"state"`
		}
		return e.Type == "profile.changed" && json.Unmarshal(e.Data, &changed) == nil && changed.State.DeviceID == tablet
	})
	b.must("profile.refresh", nil, &ps)
	if ps.DeviceID != tablet || ps.Status.State != "active" {
		t.Fatalf("refresh after replace: %+v", ps)
	}
}
