package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"kvn/internal/admin"
	"kvn/internal/model"
	"kvn/internal/state"
)

// kvn runs the CLI in-process against a temporary home.
func kvn(t *testing.T, home string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), append([]string{"--home", home}, args...), strings.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), code
}

func TestOfflineFlow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KVN_HOME", "/nonexistent-should-not-be-used")
	if _, _, code := kvn(t, home, "", "client", "list"); code == 0 {
		t.Fatal("uninitialized home accepted")
	}
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatalf("init: %s", e)
	}
	if _, _, code := kvn(t, home, "", "init"); code == 0 {
		t.Fatal("second init succeeded")
	}
	out, e, code := kvn(t, home, "", "client", "add", "alice", "--quota", "50GB", "--expires", "2027-01-31", "--max-devices", "1")
	if code != 0 {
		t.Fatalf("client add: %s", e)
	}
	cid := strings.TrimSpace(out)
	out, e, code = kvn(t, home, "", "device", "add", "alice", "--name", "phone")
	if code != 0 || out != "" || !strings.Contains(e, "no servers with VLESS") {
		t.Fatalf("device add: %d %q %q", code, out, e)
	}
	if _, e, code := kvn(t, home, "", "device", "add", cid); code == 0 || !strings.Contains(e, "device limit") {
		t.Fatalf("device limit not enforced by CLI: %s", e)
	}
	if _, e, code := kvn(t, home, "", "client", "pause", "alice"); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := kvn(t, home, "", "client", "revoke", "alice"); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := kvn(t, home, "", "client", "resume", "alice"); code == 0 || !strings.Contains(e, "revoked") {
		t.Fatalf("resume of revoked client: %s", e)
	}
	out, _, _ = kvn(t, home, "", "client", "list")
	if !strings.Contains(out, "alice") || !strings.Contains(out, "revoked") || !strings.Contains(out, "50.0 GB") && !strings.Contains(out, "46.6 GiB") {
		t.Fatalf("client list:\n%s", out)
	}

	h := &admin.Home{Dir: home}
	rep, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	v, _ := model.NewView(rep)
	c := v.Clients[cid]
	p, ok := v.PolicyOf(c)
	if !ok || p.QuotaBytes != 50e9 || p.MaxDevices != 1 || p.ExpiresAt.Format("2006-01-02") != "2027-01-31" {
		t.Fatalf("policy = %+v", p)
	}
	if len(v.Devices) != 1 {
		t.Fatalf("devices = %d", len(v.Devices))
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]uint64{"0": 0, "1000": 1000, "50GB": 50e9, "1.5GiB": 3 << 29, "10mb": 10e6, "2T": 2e12} {
		got, err := parseSize(in)
		if err != nil || got != want {
			t.Errorf("%s: %d %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"abc", "5XB", "-1"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestQR(t *testing.T) {
	var b bytes.Buffer
	if err := printQR(&b, "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=reality"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) < 10 || !strings.Contains(b.String(), "▀") {
		t.Fatalf("unexpected QR output:\n%s", b.String())
	}
}

func TestAdminCommandsOffline(t *testing.T) {
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	h := &admin.Home{Dir: home}
	cfg, _ := h.Config()
	// A delegated admin key, as a second admin device would have.
	priv, _ := h.AdminKey()
	rep, _ := h.Replica()
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	id2 := string(state.KeyIDOf(pub2))
	if _, err := admin.SignRaw(rep, priv, state.KindAdmin, id2, pub2, false); err != nil {
		t.Fatal(err)
	}
	h.SaveReplica(rep)

	out, e, code := kvn(t, home, "", "admin", "list")
	if code != 0 || !strings.Contains(out, cfg.ClusterID) || !strings.Contains(out, "root (cannot be revoked)") ||
		!strings.Contains(out, "this home") || !strings.Contains(out, id2) || !strings.Contains(out, "root recovery: enabled") {
		t.Fatalf("admin list (%d, %s):\n%s", code, e, out)
	}
	if _, e, code := kvn(t, home, "", "admin", "revoke", cfg.ClusterID); code == 0 || !strings.Contains(e, "cannot be revoked") {
		t.Fatalf("root revoke: %s", e)
	}
	if _, e, code := kvn(t, home, "", "admin", "revoke", id2); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := kvn(t, home, "", "admin", "revoke", id2); code == 0 || !strings.Contains(e, "already revoked") {
		t.Fatalf("second revoke: %s", e)
	}
	if _, e, code := kvn(t, home, "", "admin", "root-recovery", "disable"); code != 0 {
		t.Fatal(e)
	}
	out, _, _ = kvn(t, home, "", "admin", "list")
	if !strings.Contains(out, "root recovery: disabled") || !strings.Contains(out, "revoked") {
		t.Fatalf("admin list after changes:\n%s", out)
	}
	rep, _ = h.Replica()
	set, err := model.ClusterSettings(rep.Get, cfg.ClusterID)
	if err != nil || !set.RootRecoveryDisabled || set.Name != "fam" {
		t.Fatalf("cluster settings = %+v, %v", set, err)
	}
	if _, e, code := kvn(t, home, "", "admin", "root-recovery", "enable"); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := kvn(t, home, "", "admin", "recover", "--host", "127.0.0.1"); code == 0 || !strings.Contains(e, "already initialized") {
		t.Fatalf("recover into initialized home: %s", e)
	}
}

// "server remove" keeps (default) or revokes the admins that server added
// through root recovery, so replicas agree after the node's tombstone.
func TestServerRemoveVouchedAdmins(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		home := t.TempDir()
		if _, e, code := kvn(t, home, "", "init"); code != 0 {
			t.Fatal(e)
		}
		h := &admin.Home{Dir: home}
		priv, _ := h.AdminKey()
		rep, _ := h.Replica()
		nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
		nid := string(state.KeyIDOf(nodePub))
		cert, err := admin.Sign(rep, priv, model.KindNode, nid, model.Node{Name: "n1", Address: "127.0.0.1", NodeKey: nodePub, Status: model.NodeActive}, false)
		if err != nil {
			t.Fatal(err)
		}
		rPub, _, _ := ed25519.GenerateKey(rand.Reader)
		v, _ := model.VouchAdmin(cert, nodePriv, rPub, rep.Clock.Now())
		if _, err := rep.Apply(v); err != nil {
			t.Fatal(err)
		}
		h.SaveReplica(rep)
		h.PutServer(admin.Server{Name: "n1", Host: "127.0.0.1", SSHPort: 1, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", NodeID: nid})

		args := []string{"server", "remove", "n1"}
		if revoke {
			args = append(args, "--revoke-vouched")
		}
		_, e, code := kvn(t, home, "", args...)
		if code != 0 {
			t.Fatalf("server remove: %s", e)
		}
		rid := string(state.KeyIDOf(rPub))
		if revoke != strings.Contains(e, "revoking admin key "+rid) || revoke == strings.Contains(e, "keeping admin key "+rid) {
			t.Fatalf("revoke=%v, output:\n%s", revoke, e)
		}
		rep, err = h.Replica() // re-verifies everything from scratch
		if err != nil {
			t.Fatal(err)
		}
		a, ok := rep.Get(state.KindAdmin, rid)
		if !ok || a.Deleted != revoke {
			t.Fatalf("revoke=%v: admin record ok=%v deleted=%v", revoke, ok, a.Deleted)
		}
		if n, _ := rep.Get(model.KindNode, nid); !n.Deleted {
			t.Fatal("node not removed")
		}
		set, _ := model.ClusterSettings(rep.Get, rep.ClusterID())
		if revoke == slices.Contains(set.RecoveredAdmins, rid) {
			t.Fatalf("revoke=%v: recovered admins %v", revoke, set.RecoveredAdmins)
		}
		// The removed node cannot vouch any more.
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		v2, _ := model.VouchAdmin(cert, nodePriv, p, rep.Clock.Now())
		if _, err := rep.Apply(v2); !errors.Is(err, model.ErrVoucherRemoved) {
			t.Fatalf("vouch by removed node: %v", err)
		}
	}
}
