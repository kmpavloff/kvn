package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/state"
	"kvn/internal/store"
)

// inviteRecords: a cluster with an enrollment user, a client and a device
// with an invite; it returns the records and the token.
func (c *testCluster) inviteRecords(dev string) ([]state.Record, []byte) {
	tok, hash := model.NewInviteToken()
	d := device("c-1", time.Now())
	d.Type = model.DeviceApp
	d.Invite = &model.Invite{TokenHash: hash, ExpiresAt: time.Now().Add(72 * time.Hour).Truncate(time.Second)}
	return []state.Record{
		c.sign(model.KindCluster, c.rep.ClusterID(), model.Cluster{Name: "it", Enrollment: &model.Enrollment{VLESSUUID: enrollUUID}}, false),
		c.sign(model.KindClient, "c-1", model.Client{Name: "alice", Status: model.ClientActive}, false),
		c.sign(model.KindDevice, dev, d, false),
	}, tok
}

// reset is the admin's "device invite --reset": a new invite and a new
// credential.
func (c *testCluster) reset(dev string) (state.Record, []byte) {
	rec, _ := c.rep.Get(model.KindDevice, dev)
	var d model.Device
	json.Unmarshal(rec.Payload, &d)
	tok, hash := model.NewInviteToken()
	d.VLESSUUID = model.NewUUID()
	d.Invite = &model.Invite{TokenHash: hash, ExpiresAt: time.Now().Add(72 * time.Hour).Truncate(time.Second)}
	return c.sign(model.KindDevice, dev, d, false), tok
}

func serve(t *testing.T, h http.Handler, path string, req any) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(req)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "http://"+clientapi.ServiceAddr+path, bytes.NewReader(b)))
	return rr.Code, rr.Body.Bytes()
}

func (c *testCluster) enroll(n *clusterNode, dev string, tok []byte, key ed25519.PrivateKey) (int, string) {
	c.t.Helper()
	r := clientapi.NewRequest(clientapi.MethodEnroll, c.rep.ClusterID(), "", dev, n.now())
	r.DeviceKey = key.Public().(ed25519.PublicKey)
	r.Token = tok
	r.Sign(key)
	code, body := serve(c.t, n.a.EnrollHandler(), clientapi.PathEnroll, r)
	if code == 200 {
		return code, ""
	}
	return code, errCode(c.t, body)
}

// profile asks node n for the device's profile; it returns the HTTP code
// and the error code ("" on success).
func (c *testCluster) profile(n *clusterNode, dev string, key ed25519.PrivateKey) (int, string) {
	c.t.Helper()
	r := clientapi.NewRequest(clientapi.MethodProfile, c.rep.ClusterID(), n.id, dev, n.now())
	r.Sign(key)
	code, body := serve(c.t, n.a.ClientHandler(), clientapi.PathProfile, r)
	if code == 200 {
		var p clientapi.Profile
		if err := clientapi.DecodeStrict(bytes.NewReader(body), &p); err != nil || p.NodeID != n.id || p.DeviceID != dev {
			c.t.Fatalf("profile from %s: %v %s", n.id, err, body)
		}
		return code, ""
	}
	return code, errCode(c.t, body)
}

func (c *testCluster) status(n *clusterNode, dev string, key ed25519.PrivateKey) (int, clientapi.Status) {
	c.t.Helper()
	r := clientapi.NewRequest(clientapi.MethodStatus, c.rep.ClusterID(), n.id, dev, n.now())
	r.Sign(key)
	code, body := serve(c.t, n.a.EnrollHandler(), clientapi.PathStatus, r)
	var st clientapi.StatusResponse
	json.Unmarshal(body, &st)
	return code, st.Status
}

var statusReset = clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}

// An app that enrolled through node 1 works with every node within a
// round (the observation goes out at once): profile and status from node
// 2, the admin sees the enrollment from node 3; node 1 going away changes
// nothing. A revoked device keeps its observations, so its app hears
// "revoked" everywhere.
func TestPeerEnrollAnyNode(t *testing.T) {
	// No periodic rounds: the observation must go out at once.
	c := newCluster(t, 3, func(o *Options) { o.PeerInterval, o.PeerJitter = time.Hour, 0 })
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	inv, tok := c.inviteRecords("d-1")
	recs := append(c.base(n0, n1, n2), inv...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })
	key := newKey()
	if code, e := c.profile(n1, "d-1", key); code != 401 {
		t.Fatalf("profile before enrolling: %d %s", code, e)
	}
	if code, e := c.enroll(n0, "d-1", tok, key); code != 200 {
		t.Fatalf("enroll: %d %s", code, e)
	}
	start := time.Now()
	waitFor(t, 2*time.Second, "profile from vps2", func() bool { code, _ := c.profile(n1, "d-1", key); return code == 200 })
	t.Logf("vps2 served the app %s after it enrolled through vps1", time.Since(start).Round(time.Millisecond))
	if code, st := c.status(n2, "d-1", key); code != 200 || st.State != clientapi.StateActive {
		t.Fatalf("status from vps3: %d %+v", code, st)
	}
	if st := n2.a.Status().Devices["d-1"]; st.EnrolledAt == nil || st.EnrollConflict {
		t.Fatalf("admin status at vps3: %+v", st)
	}
	at0 := n0.a.Status().Devices["d-1"].EnrolledAt
	if at2 := n2.a.Status().Devices["d-1"].EnrolledAt; !at0.Equal(*at2) {
		t.Fatalf("enrolled_at differs: %v %v", at0, at2)
	}
	// The link is used: on every node, also for the same app after the
	// retry window... and the same app retrying within it gets its answer
	// on another node, without a new observation.
	if code, e := c.enroll(n1, "d-1", tok, newKey()); code != 403 || e != clientapi.CodeInviteUsed {
		t.Fatalf("second app on vps2: %d %s", code, e)
	}
	if code, e := c.enroll(n2, "d-1", tok, key); code != 200 {
		t.Fatalf("retry on vps3: %d %s", code, e)
	}
	if n := len(n2.a.Obs("d-1")); n != 1 {
		t.Fatalf("observations at vps3 after the retry: %d", n)
	}
	waitFor(t, 3*time.Second, "in sync with the observation", func() bool { return c.allInSync() })

	// Node 1 goes away: the others still serve the app.
	n0.cancel()
	c.net.link(n0.id, n1.id, false)
	c.net.link(n0.id, n2.id, false)
	if code, e := c.profile(n1, "d-1", key); code != 200 {
		t.Fatalf("profile from vps2 with vps1 gone: %d %s", code, e)
	}

	// Revoked: every node keeps the observation and tells the app.
	c.deliver(n1, c.sign(model.KindDevice, "d-1", model.DeviceTombstone{ClientID: "c-1"}, true))
	waitFor(t, 3*time.Second, "revocation at vps3", func() bool {
		_, st := c.status(n2, "d-1", key)
		return st.Reason == clientapi.ReasonDeviceRevoked
	})
	if len(n2.a.Obs("d-1")) != 1 || len(n1.a.Obs("d-1")) != 1 {
		t.Fatal("observations of a revoked device dropped")
	}
}

// The admin resets a device while reaching only node 3; the new
// installation enrolls through node 2: the old key gets device_reset from
// every node, the new one works on every node.
func TestPeerResetThroughAnotherNode(t *testing.T) {
	c := newCluster(t, 3, nil)
	n0, n1, n2 := c.nodes[0], c.nodes[1], c.nodes[2]
	c.start()
	inv, tok := c.inviteRecords("d-1")
	recs := append(c.base(n0, n1, n2), inv...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	old := newKey()
	if code, e := c.enroll(n0, "d-1", tok, old); code != 200 {
		t.Fatalf("enroll: %d %s", code, e)
	}
	waitFor(t, 3*time.Second, "enrollment everywhere", func() bool {
		for _, n := range c.nodes {
			if code, _ := c.profile(n, "d-1", old); code != 200 {
				return false
			}
		}
		return true
	})
	rec, tok2 := c.reset("d-1")
	c.deliver(n2, rec)
	waitFor(t, 3*time.Second, "reset everywhere", func() bool { return c.converged() })
	// Before the new installation enrolls, the old one hears why.
	for _, n := range c.nodes {
		if code, e := c.profile(n, "d-1", old); code != 403 || e != clientapi.CodeDeviceReset {
			t.Fatalf("old key at %s before re-enrollment: %d %s", n.id, code, e)
		}
	}
	fresh := newKey()
	if code, e := c.enroll(n1, "d-1", tok2, fresh); code != 200 {
		t.Fatalf("re-enroll through vps2: %d %s", code, e)
	}
	waitFor(t, 3*time.Second, "new installation everywhere", func() bool {
		for _, n := range c.nodes {
			if code, _ := c.profile(n, "d-1", fresh); code != 200 {
				return false
			}
		}
		return true
	})
	for _, n := range c.nodes {
		if code, e := c.profile(n, "d-1", old); code != 403 || e != clientapi.CodeDeviceReset {
			t.Fatalf("old key at %s: %d %s", n.id, code, e)
		}
		if _, st := c.status(n, "d-1", old); st != statusReset {
			t.Fatalf("old key's status at %s: %+v", n.id, st)
		}
		if st := n.a.Status().Devices["d-1"]; st.EnrolledAt == nil || st.EnrollConflict {
			t.Fatalf("admin status at %s: %+v", n.id, st)
		}
	}
	waitFor(t, 3*time.Second, "in sync", func() bool { return c.allInSync() })
}

// One link used on two partitioned nodes: both apps enroll; after the
// partition both nodes agree on the winner — the earlier observation even
// though the clock of its node is behind — the loser hears device_reset
// everywhere, the admin sees the conflict on both, and the nodes are in
// sync (no observation bounces).
func TestPeerDoubleEnrollmentPartition(t *testing.T) {
	c := newCluster(t, 2, nil)
	n0, n1 := c.nodes[0], c.nodes[1]
	n1.skew.Store(int64(-2 * time.Minute)) // vps2's clock is behind
	c.start()
	inv, tok := c.inviteRecords("d-1")
	recs := append(c.base(n0, n1), inv...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })
	c.net.link(n0.id, n1.id, false)
	first, second := newKey(), newKey()
	if code, e := c.enroll(n0, "d-1", tok, first); code != 200 {
		t.Fatalf("enroll on vps1: %d %s", code, e)
	}
	time.Sleep(20 * time.Millisecond)
	// Later in real time, earlier by vps2's clock: it wins.
	if code, e := c.enroll(n1, "d-1", tok, second); code != 200 {
		t.Fatalf("enroll on vps2: %d %s", code, e)
	}
	c.net.link(n0.id, n1.id, true)
	waitFor(t, 5*time.Second, "both nodes agree", func() bool {
		for _, n := range c.nodes {
			if code, _ := c.profile(n, "d-1", second); code != 200 {
				return false
			}
			if code, e := c.profile(n, "d-1", first); code != 403 || e != clientapi.CodeDeviceReset {
				return false
			}
		}
		return c.allInSync()
	})
	for _, n := range c.nodes {
		if st := n.a.Status().Devices["d-1"]; st.EnrolledAt == nil || !st.EnrollConflict {
			t.Fatalf("admin status at %s: %+v", n.id, st)
		}
		if len(n.a.Obs("d-1")) != 2 {
			t.Fatalf("observations at %s: %d", n.id, len(n.a.Obs("d-1")))
		}
	}
	// A third app now gets invite_used everywhere; a reset clears the
	// conflict.
	if code, e := c.enroll(n0, "d-1", tok, newKey()); code != 403 || e != clientapi.CodeInviteUsed {
		t.Fatalf("third app: %d %s", code, e)
	}
	rec, _ := c.reset("d-1")
	c.deliver(n0, rec)
	waitFor(t, 3*time.Second, "conflict cleared by the reset", func() bool {
		for _, n := range c.nodes {
			if st := n.a.Status().Devices["d-1"]; st.EnrollConflict || st.EnrolledAt != nil {
				return false
			}
		}
		return true
	})
}

// obsAt signs an observation of node key.
func obsAt(key ed25519.PrivateKey, dev string, devKey ed25519.PublicKey, inv *model.Invite, at time.Time) state.EnrollObs {
	o := state.EnrollObs{NodeID: string(state.KeyIDOf(key.Public().(ed25519.PublicKey))), DeviceID: dev, DeviceKey: devKey,
		TokenHash: inv.TokenHash, InviteExpires: inv.ExpiresAt.UnixMilli(), EnrolledAt: at.UnixMilli()}
	o.Sign(key)
	return o
}

func inviteOf(t *testing.T, c *testCluster, dev string) *model.Invite {
	t.Helper()
	rec, _ := c.rep.Get(model.KindDevice, dev)
	var d model.Device
	json.Unmarshal(rec.Payload, &d)
	return d.Invite
}

// Observations from neighbours: kept only with the signature of their
// node; one of a node unknown here or removed, or of a device without a
// record, is skipped without a refusal; a malformed or forged one is
// refused; a flood from a compromised node stays within the bounds; a
// removed node's observations stay (dormant) and count, but are not
// passed on; everything survives a restart.
func TestEnrollObsAcceptance(t *testing.T) {
	c := newCluster(t, 4, nil)
	n0, n1, n2, gone := c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[3]
	inv, _ := c.inviteRecords("d-1")
	c.deliver(n0, append(c.base(n0, n1, n2, gone), inv...)...)
	a := n0.a
	iv := inviteOf(t, c, "d-1")
	k1, k2, kg := n1.a.Identity().NodeKey, n2.a.Identity().NodeKey, gone.a.Identity().NodeKey
	app := newKey()
	now := time.Now()

	valid := obsAt(k1, "d-1", app.Public().(ed25519.PublicKey), iv, now)
	if n, rej := a.AcceptObs([]state.EnrollObs{valid}); n != 1 || len(rej) != 0 {
		t.Fatalf("valid: %d %+v", n, rej)
	}
	if n, rej := a.AcceptObs([]state.EnrollObs{valid}); n != 0 || len(rej) != 0 {
		t.Fatalf("again: %d %+v", n, rej)
	}
	if code, e := c.profile(n0, "d-1", app); code != 200 {
		t.Fatalf("profile with a neighbour's observation: %d %s", code, e)
	}
	// Forged: vps2's observation signed by vps3; a malformed one.
	forged := obsAt(k2, "d-1", newKey().Public().(ed25519.PublicKey), iv, now.Add(-time.Hour))
	forged.NodeID = n1.id
	bad := valid
	bad.DeviceKey = bad.DeviceKey[:5]
	if n, rej := a.AcceptObs([]state.EnrollObs{forged, bad}); n != 0 || len(rej) != 2 {
		t.Fatalf("forged and malformed: %d %+v", n, rej)
	}
	// Unknown node, unknown device: skipped, not refused.
	stranger := newKey()
	if n, rej := a.AcceptObs([]state.EnrollObs{
		obsAt(stranger, "d-1", newKey().Public().(ed25519.PublicKey), iv, now.Add(-time.Hour)),
		obsAt(k1, "d-nope", newKey().Public().(ed25519.PublicKey), iv, now),
	}); n != 0 || len(rej) != 0 {
		t.Fatalf("unknown node or device: %d %+v", n, rej)
	}
	if code, _ := c.profile(n0, "d-1", app); code != 200 {
		t.Fatal("the enrollment in force changed")
	}
	// A flood from a compromised node (vps3): within the bounds.
	var flood []state.EnrollObs
	for i := range 200 {
		fake := &model.Invite{TokenHash: model.InviteTokenHash([]byte{byte(i), 1}), ExpiresAt: now.Add(time.Duration(i) * time.Hour)}
		if i%2 == 0 {
			fake = iv // later keys for the current invite
		}
		flood = append(flood, obsAt(k2, "d-1", newKey().Public().(ed25519.PublicKey), fake, now.Add(time.Duration(i+1)*time.Second)))
	}
	a.AcceptObs(flood)
	if n := len(a.Obs("d-1")); n > (state.EnrollInvitesPerDevice+1)*state.EnrollKeysPerInvite {
		t.Fatalf("held %d observations of one device", n)
	}
	if code, _ := c.profile(n0, "d-1", app); code != 200 {
		t.Fatal("a flood of later observations displaced the enrollment in force")
	}
	a.Tick(context.Background())
	if st := a.Status().Devices["d-1"]; !st.EnrollConflict {
		t.Fatalf("conflict not shown: %+v", st)
	}

	// A node removed later: its observation stays and counts, dormant.
	dev2, _ := c.inviteRecords("d-2")
	c.deliver(n0, dev2[2])
	iv2 := inviteOf(t, c, "d-2")
	app2 := newKey()
	if n, _ := a.AcceptObs([]state.EnrollObs{obsAt(kg, "d-2", app2.Public().(ed25519.PublicKey), iv2, now)}); n != 1 {
		t.Fatal("observation of vps4")
	}
	c.deliver(n0, c.sign(model.KindNode, gone.id, nil, true))
	if code, e := c.profile(n0, "d-2", app2); code != 200 {
		t.Fatalf("app enrolled through a removed node: %d %s", code, e)
	}
	for _, id := range a.obsDigest() {
		for _, o := range a.Obs("d-2") {
			if o.ID() == id {
				t.Fatal("a removed node's observation is passed on")
			}
		}
	}
	// A new one of the removed node is skipped.
	if n, rej := a.AcceptObs([]state.EnrollObs{obsAt(kg, "d-2", newKey().Public().(ed25519.PublicKey), iv2, now.Add(-time.Hour))}); n != 0 || len(rej) != 0 {
		t.Fatalf("new observation of a removed node: %d %+v", n, rej)
	}
	// Restart: all of it is back (the dormant one without its key).
	before := len(a.Obs("d-1"))
	b, err := New(Options{Store: n0.st, XrayAPI: n0.xr, RestartXray: n0.xr.Restart, XrayConfigPath: n0.xr.configPath,
		XrayConfigGID: -1, Log: a.opt.Log, Now: n0.now})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Obs("d-1")) != before || len(b.Obs("d-2")) != 1 {
		t.Fatalf("after a restart: %d of %d, %d", len(b.Obs("d-1")), before, len(b.Obs("d-2")))
	}
}

// Migration 3 -> 4: every M2 enrollment row becomes an observation of
// this node, signed with its key, offered to neighbours; replaced_keys
// stay a local supplement; observations survive kvn-agent reroot.
func TestEnrollmentsMigration(t *testing.T) {
	h := newHarness(t)
	did, _ := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	h.apply(h.sign(model.KindPeering, h.rep.ClusterID(), model.Peering{VLESSUUID: model.NewUUID()}, false))
	rec, _ := h.rep.Get(model.KindDevice, did)
	var dev model.Device
	json.Unmarshal(rec.Payload, &dev)
	// A second device was reset since its app enrolled (row with an old
	// token); its earlier installation is in replaced_keys.
	_, oldHash := model.NewInviteToken()
	d2 := device("c-1", h.clock.Now())
	_, h2 := model.NewInviteToken()
	d2.Invite = &model.Invite{TokenHash: h2, ExpiresAt: h.clock.Now().Add(time.Hour)}
	h.apply(h.sign(model.KindDevice, "d-2", d2, false))
	h.stop()

	// The database as an M3.2 agent left it: schema 3, M2 rows.
	path := filepath.Join(h.dir, "kvn.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE enroll_obs; PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	key, key2, replaced := newKey(), newKey(), newKey()
	at := h.clock.Now().Add(-time.Hour).Truncate(time.Millisecond)
	for _, e := range []store.Enrollment{
		{DeviceID: did, DeviceKey: key.Public().(ed25519.PublicKey), TokenHash: dev.Invite.TokenHash, EnrolledAt: at},
		{DeviceID: "d-2", DeviceKey: key2.Public().(ed25519.PublicKey), TokenHash: oldHash, EnrolledAt: at},
	} {
		if err := st.AddEnrollment(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddReplacedKey(did, replaced.Public().(ed25519.PublicKey), at); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.start()
	h.tick()

	obs := h.a.Obs(did)
	nodeKey := h.a.Identity().NodeKey.Public().(ed25519.PublicKey)
	if len(obs) != 1 || state.CheckEnrollObs(obs[0], nodeKey) != nil || obs[0].NodeID != h.nodeID ||
		obs[0].InviteExpires != dev.Invite.ExpiresAt.UnixMilli() || obs[0].EnrolledAt != at.UnixMilli() {
		t.Fatalf("converted observation: %+v", obs)
	}
	if rows, _ := h.st.LoadEnrollments(); len(rows) != 0 {
		t.Fatalf("rows left: %d", len(rows))
	}
	if d := h.a.obsDigest(); len(d) != 2 {
		t.Fatalf("not offered to neighbours: %v", d)
	}
	client := h.a.ClientHandler()
	if code, _ := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, key)); code != 200 {
		t.Fatalf("converted enrollment: %d", code)
	}
	if st := h.a.Status().Devices[did]; st.EnrolledAt == nil || !st.EnrolledAt.Equal(at) {
		t.Fatalf("admin status: %+v", st)
	}
	for _, c := range []struct {
		dev string
		key ed25519.PrivateKey
	}{{did, replaced}, {"d-2", key2}} {
		if code, body := h.call(client, clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, c.dev, c.key)); code != 403 || errCode(t, body) != clientapi.CodeDeviceReset {
			t.Fatalf("superseded key of %s: %d %s", c.dev, code, body)
		}
	}
	// Opening again converts nothing twice.
	h.stop()
	h.start()
	if len(h.a.Obs(did)) != 1 {
		t.Fatal("converted twice")
	}

	// Reroot keeps the observations.
	newRoot := newKey()
	recs := rerootRecords(t, h.a.Replica(), newRoot)
	h.stop()
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Reroot(st, filepath.Join(h.dir, "bak.db"), RerootRequest{RootKey: newRoot.Public().(ed25519.PublicKey), Records: recs}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.start()
	if len(h.a.Obs(did)) != 1 || len(h.a.Obs("d-2")) != 1 {
		t.Fatal("observations lost on reroot")
	}
	r := clientapi.NewRequest(clientapi.MethodProfile, h.a.Replica().ClusterID(), h.nodeID, did, h.clock.Now())
	r.Sign(key)
	if code, _ := h.call(h.a.ClientHandler(), clientapi.PathProfile, r); code != 200 {
		t.Fatalf("profile after reroot: %d", code)
	}
}

// M3.1 and M3.2 agents (no observations) and M3.3 agents work together:
// records converge with everyone and everyone is in sync; observations go
// only between the M3.3 agents, and no observation section is ever sent
// to or by an older agent; an enrollment through an older agent stays its
// own (the others answer unauthorized, as in M2).
func TestPeerEnrollMixedVersions(t *testing.T) {
	c := newCluster(t, 4, nil)
	n0, n1, m31, m32 := c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[3]
	m31.a.peerFeat = []string{peerapi.FeatureRecords}
	m32.a.peerFeat = []string{peerapi.FeatureRecords, peerapi.FeatureReports}
	old := map[string]bool{m31.id: true, m32.id: true}
	var mu sync.Mutex
	var leaks []string
	calls := 0
	c.net.inspect = func(from, to, path string, req, resp []byte) {
		if !old[from] && !old[to] {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		for _, b := range [][]byte{req, resp} {
			if strings.Contains(string(b), `"obs`) {
				leaks = append(leaks, from+"->"+to+" "+path+": "+string(b))
			}
		}
	}
	c.start()
	inv, tok := c.inviteRecords("d-1")
	inv2, tok2 := c.inviteRecords("d-2")
	recs := append(append(c.base(n0, n1, m31, m32), inv...), inv2...)
	for _, n := range c.nodes {
		c.deliver(n, recs...)
	}
	waitFor(t, 5*time.Second, "everyone converged and in sync", func() bool { return c.converged() && c.allInSync() })
	key := newKey()
	if code, e := c.enroll(n0, "d-1", tok, key); code != 200 {
		t.Fatalf("enroll on an M3.3 agent: %d %s", code, e)
	}
	waitFor(t, 3*time.Second, "the other M3.3 agent serves the app", func() bool { code, _ := c.profile(n1, "d-1", key); return code == 200 })
	never(t, 500*time.Millisecond, "an older agent learned the enrollment", func() bool {
		c1, _ := c.profile(m31, "d-1", key)
		c2, _ := c.profile(m32, "d-1", key)
		return c1 != 401 || c2 != 401
	})
	key2 := newKey()
	if code, e := c.enroll(m32, "d-2", tok2, key2); code != 200 {
		t.Fatalf("enroll on an M3.2 agent: %d %s", code, e)
	}
	never(t, 500*time.Millisecond, "an enrollment through an older agent spread", func() bool {
		code, _ := c.profile(n0, "d-2", key2)
		return code != 401
	})
	r := c.sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false)
	c.deliver(m31, r)
	waitFor(t, 3*time.Second, "records through the old agent, everyone in sync", func() bool { return c.converged() && c.allInSync() })
	for _, n := range c.nodes {
		info, _ := n.a.Info()
		if info.Has(agentapi.FeatureEnrollObs) == old[n.id] {
			t.Fatalf("%s announces %v", n.id, info.Features)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls == 0 {
		t.Fatal("no calls with the old agents seen")
	}
	if len(leaks) > 0 {
		t.Fatalf("observation sections with older agents:\n%s", strings.Join(leaks, "\n"))
	}
}

// A round with nothing new moves no observation either way.
func TestPeerObsRoundQuiet(t *testing.T) {
	c := newCluster(t, 2, func(o *Options) { o.PeerInterval, o.PeerJitter = time.Hour, 0 })
	n0, n1 := c.nodes[0], c.nodes[1]
	inv, tok := c.inviteRecords("d-1")
	recs := append(c.base(n0, n1), inv...)
	c.deliver(n0, recs...)
	c.deliver(n1, recs...)
	if code, e := c.enroll(n0, "d-1", tok, newKey()); code != 200 {
		t.Fatalf("enroll: %d %s", code, e)
	}
	var moved []string
	c.net.inspect = func(from, to, path string, req, resp []byte) {
		if strings.Contains(string(req), `"obs":[`) || strings.Contains(string(resp), `"obs":[`) {
			moved = append(moved, from+"->"+to+" "+path)
		}
	}
	for range 2 {
		for _, pair := range [][2]*clusterNode{{n0, n1}, {n1, n0}} {
			if ok, err := pair[0].a.PeerRound(context.Background(), pair[1].id); err != nil {
				t.Fatal(err)
			} else {
				_ = ok
			}
		}
	}
	if len(moved) != 1 {
		t.Fatalf("observation moved %d times: %v", len(moved), moved)
	}
	for _, pair := range [][2]*clusterNode{{n0, n1}, {n1, n0}} {
		if ok, err := pair[0].a.PeerRound(context.Background(), pair[1].id); err != nil || !ok {
			t.Fatalf("round not in sync: %v %v", ok, err)
		}
	}
}
