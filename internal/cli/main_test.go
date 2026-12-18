package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/internal/admin"
	"kvn/internal/adminops"
	"kvn/internal/agent"
	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"

	"rsc.io/qr"
)

// run is Run over SSH only (no tunnel), as the root module's build.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return Run(ctx, args, stdin, stdout, stderr, Options{})
}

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

// grantAdmin adds an admin key granted by the home's root key, as a second
// admin device would have, and returns its keys.
func grantAdmin(t *testing.T, h *admin.Home) (ed25519.PublicKey, ed25519.PrivateKey, *state.Replica) {
	t.Helper()
	root, _ := h.AdminKey()
	rep, err := h.Replica()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	grant, err := rep.SignGrant(root, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Apply(grant); err != nil {
		t.Fatal(err)
	}
	return pub, priv, rep
}

func TestAdminCommandsOffline(t *testing.T) {
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	h := &admin.Home{Dir: home}
	cfg, _ := h.Config()
	pub2, _, rep := grantAdmin(t, h)
	id2 := string(state.KeyIDOf(pub2))
	h.SaveReplica(rep)

	out, e, code := kvn(t, home, "", "admin", "list")
	if code != 0 || !strings.Contains(out, cfg.ClusterID+"  root") || !strings.Contains(out, "this home") || !strings.Contains(out, id2) {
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
	out, _, _ = kvn(t, home, "", "admin", "list")
	if !strings.Contains(out, id2+"  helper  revoked") {
		t.Fatalf("admin list after revoke:\n%s", out)
	}
	if _, e, code := kvn(t, home, "", "admin", "recover", "--host", "127.0.0.1"); code == 0 || !strings.Contains(e, "already initialized") {
		t.Fatalf("recover into initialized home: %s", e)
	}
	for _, gone := range [][]string{{"admin", "root-recovery", "disable"}, {"server", "remove", "x", "--revoke-vouched"}} {
		if _, _, code := kvn(t, home, "", gone...); code == 0 {
			t.Fatalf("%v still accepted", gone)
		}
	}
}

// "admin revoke" re-signs with the root key what the revoked key signed,
// or with --discard drops it; it needs the root key; the revoked key
// cannot be granted again.
func TestAdminRevoke(t *testing.T) {
	for _, discard := range []bool{false, true} {
		home := t.TempDir()
		if _, e, code := kvn(t, home, "", "init"); code != 0 {
			t.Fatal(e)
		}
		h := &admin.Home{Dir: home}
		root, _ := h.AdminKey()
		rootID := state.KeyIDOf(root.Public().(ed25519.PublicKey))
		aPub, aPriv, rep := grantAdmin(t, h)
		aID := string(state.KeyIDOf(aPub))
		for _, x := range []struct {
			priv ed25519.PrivateKey
			id   string
		}{{aPriv, "c-a"}, {root, "c-r"}} {
			if _, err := admin.Sign(rep, x.priv, model.KindClient, x.id, model.Client{Name: x.id, Status: model.ClientActive}, false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := admin.Sign(rep, aPriv, model.KindDevice, "d-a", nil, true); err != nil {
			t.Fatal(err)
		}
		h.SaveReplica(rep)

		args := []string{"admin", "revoke", aID}
		if discard {
			args = append(args, "--discard")
		}
		_, e, code := kvn(t, home, "", args...)
		if code != 0 {
			t.Fatalf("revoke: %s", e)
		}
		verb := "re-sign"
		if discard {
			verb = "drop"
		}
		if !strings.Contains(e, verb+" client/c-a") || !strings.Contains(e, verb+" deletion of device/d-a") || strings.Contains(e, "c-r") {
			t.Fatalf("discard=%v: output:\n%s", discard, e)
		}
		rep, err := h.Replica() // re-verifies everything from scratch
		if err != nil {
			t.Fatal(err)
		}
		c, ok := rep.Get(model.KindClient, "c-a")
		if ok == discard || ok && c.Author != rootID {
			t.Fatalf("discard=%v: c-a present=%v author=%s", discard, ok, c.Author)
		}
		if _, ok := rep.Get(model.KindClient, "c-r"); !ok {
			t.Fatal("record of the root lost")
		}
		if rep.Granted(state.KeyID(aID)) || len(rep.AuthoredBy(state.KeyID(aID))) != 0 {
			t.Fatal("revoked key still in effect")
		}
		if _, err := rep.SignGrant(root, aPub); !errors.Is(err, state.ErrRevoked) {
			t.Fatalf("re-grant of a revoked key: %v", err)
		}
	}

	// A home whose key is not the root key cannot revoke.
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init"); code != 0 {
		t.Fatal(e)
	}
	h := &admin.Home{Dir: home}
	cfg, _ := h.Config()
	root, _ := h.Replica()
	aPub, aPriv, rep := grantAdmin(t, h)
	h.SaveReplica(rep)
	cfg.RootKey, _ = h.RootKey()
	b, _ := json.Marshal(cfg)
	os.WriteFile(filepath.Join(home, "config.json"), b, 0o600)
	os.WriteFile(filepath.Join(home, "admin.key"), aPriv.Seed(), 0o600)
	if r, _ := h.Replica(); r.ClusterID() != root.ClusterID() {
		t.Fatal("home setup")
	}
	if _, e, code := kvn(t, home, "", "admin", "revoke", string(state.KeyIDOf(aPub))); code == 0 || !strings.Contains(e, "needs the cluster root key") {
		t.Fatalf("revoke from a non-root home: %s", e)
	}
}

// The offline part of "admin recover": records read from a node are
// re-signed with a new root key and the node's database is re-rooted;
// the restarted agent serves the same devices with the same usage and
// refuses the old root key.
func TestRecoverResign(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kvn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := agent.Init(st, oldPub)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := id.Public()
	old := state.NewReplica(oldPub)
	sign := func(priv ed25519.PrivateKey, kind, rid string, payload any) state.Record {
		t.Helper()
		r, err := admin.Sign(old, priv, kind, rid, payload, false)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	grant, _ := old.SignGrant(oldPriv, aPub)
	old.Apply(grant)
	recs := []state.Record{grant,
		sign(oldPriv, model.KindNode, id.NodeID(), model.Node{Name: "vps1", Address: "203.0.113.1", NodeKey: pub.NodeKey, Status: model.NodeActive,
			VLESS: &model.VLESS{Port: 443, SNI: "a.example", Dest: "a.example:443", PublicKey: pub.RealityPublicKey, ShortIDs: []string{"01"}}}),
		sign(oldPriv, model.KindCluster, old.ClusterID(), model.Cluster{Name: "fam"}),
		sign(aPriv, model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}),
		sign(oldPriv, model.KindDevice, "d-1", model.Device{ClientID: "c-1", Name: "laptop", Type: model.DeviceThird, VLESSUUID: model.NewUUID()}),
	}
	k := state.UsageKey{Node: id.NodeID(), Device: "d-1", Period: "2026-12"}
	if err := st.SavePoll(map[state.UsageKey]state.Usage{k: {Up: 1, Down: 2}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceRecords(recs, nil); err != nil {
		t.Fatal(err)
	}

	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	carry, dropped, err := adminops.ResignForReroot(old, newPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dropped, []string{string(state.KeyIDOf(aPub))}) || len(carry) != 4 {
		t.Fatalf("dropped %v, carry %d", dropped, len(carry))
	}
	if _, err := agent.Reroot(st, filepath.Join(dir, "bak"), agent.RerootRequest{RootKey: newPub, Records: carry}); err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Options{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := model.NewView(a.Replica())
	d := v.Devices["d-1"]
	if a.Replica().ClusterID() != string(state.KeyIDOf(newPub)) || v.ClusterName != "fam" || d == nil {
		t.Fatalf("after re-root: cluster %s name %q device %+v", a.Replica().ClusterID(), v.ClusterName, d)
	}
	if old, _ := model.NewView(old); old.Devices["d-1"].VLESSUUID != d.VLESSUUID || v.Clients["c-1"] == nil {
		t.Fatal("device credentials or client changed")
	}
	if u := a.Usage().Total("d-1", "2026-12"); u.Up+u.Down != 3 {
		t.Fatalf("usage = %+v", u)
	}
	r := state.Record{Kind: model.KindClient, ID: "c-1", Version: state.HLC{Wall: 1 << 50}, Payload: []byte(`{"name":"x","status":"paused"}`)}
	r.Sign(oldPriv)
	if resp := a.Apply([]state.Record{r}); len(resp.Rejected) != 1 {
		t.Fatalf("record by the old root key accepted: %+v", resp)
	}
}

// Invites offline: the link carries the root key, the enrollment user,
// the node and the token whose hash is in the signed device record, and no
// device credentials; "device invite" replaces the token.
func TestInviteOffline(t *testing.T) {
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	kvn(t, home, "", "client", "add", "alice")
	if _, e, code := kvn(t, home, "", "device", "add", "alice", "--invite"); code == 0 || !strings.Contains(e, "no servers") {
		t.Fatalf("invite without servers: %s", e)
	}
	// A node record, as "server add" would sign it.
	h := &admin.Home{Dir: home}
	rep, _ := h.Replica()
	priv, _ := h.AdminKey()
	nodePub, _, _ := ed25519.GenerateKey(rand.Reader)
	nid := string(state.KeyIDOf(nodePub))
	if _, err := admin.Sign(rep, priv, model.KindNode, nid, model.Node{Name: "n1", Address: "203.0.113.5", NodeKey: nodePub,
		Status: model.NodeActive, VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443",
			PublicKey: "rq4eK3n2EfXyOhWtd8bA0eC7mKlZ-4OxH0WvP9QcNkA", ShortIDs: []string{"0123456789abcdef"}, Fingerprint: "chrome"}}, false); err != nil {
		t.Fatal(err)
	}
	h.SaveReplica(rep)

	out, e, code := kvn(t, home, "", "device", "add", "alice", "--name", "phone", "--invite", "--invite-ttl", "2h")
	if code != 0 {
		t.Fatalf("device add --invite: %s", e)
	}
	link := strings.TrimSpace(out)
	inv, err := invite.Parse(link)
	if err != nil {
		t.Fatalf("%v: %q", err, link)
	}
	if code, err := qr.Encode(link, qr.L); err != nil || code.Size > 53 {
		t.Fatalf("invite QR: %v", err)
	} else {
		t.Logf("invite link: %d chars, QR %dx%d modules", len(link), code.Size, code.Size)
	}
	rep, _ = h.Replica()
	v, _ := model.NewView(rep)
	d := v.Devices[inv.DeviceID]
	if d == nil || d.Type != model.DeviceApp || d.Invite == nil || !bytes.Equal(d.Invite.TokenHash, model.InviteTokenHash(inv.Token)) ||
		!d.Invite.ExpiresAt.Equal(inv.ExpiresAt) {
		t.Fatalf("device record vs link: %+v %+v", d, inv)
	}
	if v.Cluster == nil || v.Cluster.Enrollment == nil || v.Cluster.Enrollment.VLESSUUID != inv.EnrollUUID || v.ClusterName != "fam" {
		t.Fatalf("cluster record: %+v", v.Cluster)
	}
	if inv.ClusterID() != rep.ClusterID() || len(inv.Nodes) != 1 || inv.Nodes[0].Address != "203.0.113.5" || inv.Nodes[0].Fingerprint != "" {
		t.Fatalf("link content: %+v", inv)
	}
	if strings.Contains(link, d.VLESSUUID) || bytes.Contains([]byte(link), []byte(strings.ReplaceAll(d.VLESSUUID, "-", ""))) {
		t.Fatal("device credentials in the link")
	}
	if left := time.Until(d.Invite.ExpiresAt); left > 2*time.Hour || left < 2*time.Hour-time.Minute {
		t.Fatalf("ttl: %s", left)
	}
	if out, _, _ := kvn(t, home, "", "device", "list"); !strings.Contains(out, "invited until") {
		t.Fatalf("device list:\n%s", out)
	}
	// Re-issue: a new token, the old hash is gone; same enrollment user.
	out, e, code = kvn(t, home, "", "device", "invite", "phone")
	if code != 0 {
		t.Fatalf("device invite: %s", e)
	}
	inv2, err := invite.Parse(strings.TrimSpace(out))
	if err != nil || bytes.Equal(inv2.Token, inv.Token) || inv2.EnrollUUID != inv.EnrollUUID || inv2.DeviceID != inv.DeviceID {
		t.Fatalf("re-issued invite: %v %+v", err, inv2)
	}
	rep, _ = h.Replica()
	v, _ = model.NewView(rep)
	if !bytes.Equal(v.Devices[inv.DeviceID].Invite.TokenHash, model.InviteTokenHash(inv2.Token)) {
		t.Fatal("record not updated")
	}
	if v.Devices[inv.DeviceID].VLESSUUID != d.VLESSUUID {
		t.Fatal("a plain re-issue changed the device credential")
	}
	// Reset: a new token and a new credential; the rest of the device stays.
	out, e, code = kvn(t, home, "", "device", "invite", "phone", "--reset")
	if code != 0 || !strings.Contains(e, "no longer work") {
		t.Fatalf("device invite --reset: %d %s", code, e)
	}
	inv3, err := invite.Parse(strings.TrimSpace(out))
	if err != nil || bytes.Equal(inv3.Token, inv2.Token) || inv3.DeviceID != inv.DeviceID {
		t.Fatalf("reset invite: %v %+v", err, inv3)
	}
	rep, _ = h.Replica()
	v, _ = model.NewView(rep)
	nd := v.Devices[inv.DeviceID]
	if nd.VLESSUUID == d.VLESSUUID || nd.Name != d.Name || nd.ClientID != d.ClientID || !nd.CreatedAt.Equal(d.CreatedAt) ||
		!bytes.Equal(nd.Invite.TokenHash, model.InviteTokenHash(inv3.Token)) {
		t.Fatalf("device after reset: %+v (before %+v)", nd, d)
	}
}

func TestClusterRename(t *testing.T) {
	home := t.TempDir()
	if _, _, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal("init failed")
	}
	if _, errOut, code := kvn(t, home, "", "cluster", "rename", "Дом"); code != 0 || !strings.Contains(errOut, `"Дом"`) {
		t.Fatalf("rename: %d %s", code, errOut)
	}
	cfg, err := (&admin.Home{Dir: home}).Config()
	if err != nil || cfg.ClusterName != "Дом" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
	if _, _, code := kvn(t, home, "", "cluster", "rename"); code != 2 {
		t.Fatalf("rename without a name: %d", code)
	}
	if _, _, code := kvn(t, home, "", "cluster", "rename", " x"); code != 2 {
		t.Fatalf("rename to a bad name: %d", code)
	}
}
