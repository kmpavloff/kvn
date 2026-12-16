package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/core/profile"
	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/state"
)

// cluster2 is a cluster of two in-process nodes with M2 agents: records
// reach both (the admin delivers them), an enrollment only the node that
// accepted it. nodes[0] is the first by node ID.
type cluster2 struct {
	t     *testing.T
	priv  ed25519.PrivateKey
	rep   *state.Replica
	nodes []*fakenode.Node
	ids   []string
	pubs  []agentapi.Public
	net   *fakenode.Cluster
	tok   []byte
	exp   time.Time
}

func newCluster2(t *testing.T) *cluster2 { return newClusterN(t, 2) }

// newClusterN is cluster2 with n nodes.
func newClusterN(t *testing.T, n int) *cluster2 {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h := &cluster2{t: t, priv: priv, rep: state.NewReplica(pub)}
	type started struct {
		n  *fakenode.Node
		id agentapi.Public
	}
	var ns []started
	for range n {
		x := fakenode.New(t)
		ns = append(ns, started{x, x.Start(pub)})
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i].id.NodeID < ns[j].id.NodeID })
	for _, s := range ns {
		h.nodes, h.ids, h.pubs = append(h.nodes, s.n), append(h.ids, s.id.NodeID), append(h.pubs, s.id)
	}
	h.net = fakenode.NewCluster(h.nodes...)

	tok, hash := model.NewInviteToken()
	h.tok, h.exp = tok, time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	var recs []state.Record
	for i := range h.nodes {
		recs = append(recs, h.sign(model.KindNode, h.ids[i], model.Node{Name: "n" + string(rune('1'+i)), Address: h.addr(i),
			NodeKey: h.pubs[i].NodeKey, Status: model.NodeActive,
			VLESS: &model.VLESS{Port: 443, SNI: "www.example.com", Dest: "www.example.com:443", PublicKey: h.pubs[i].RealityPublicKey,
				ShortIDs: []string{"0123456789abcdef"}, Fingerprint: "chrome"}}))
	}
	recs = append(recs,
		h.sign(model.KindCluster, h.rep.ClusterID(), model.Cluster{Name: "fam", Enrollment: &model.Enrollment{VLESSUUID: enrollUUID}}),
		h.sign(model.KindPolicy, "p-1", model.Policy{Name: "alice", QuotaBytes: 50e9, Period: model.PeriodMonth}),
		h.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientActive}),
		h.sign(model.KindDevice, "d-1", model.Device{ClientID: "c-1", Name: "phone", Type: model.DeviceApp, CreatedAt: time.Now().UTC(),
			VLESSUUID: model.NewUUID(), Invite: &model.Invite{TokenHash: hash, ExpiresAt: h.exp}}))
	h.apply(recs)
	return h
}

func (h *cluster2) addr(i int) string { return "203.0.113." + string(rune('1'+i)) }

func (h *cluster2) sign(kind, id string, payload any) state.Record {
	body, _ := json.Marshal(payload)
	rec := state.Record{Kind: kind, ID: id, Version: h.rep.Clock.Now(), Payload: body}
	rec.Sign(h.priv)
	if _, err := h.rep.Apply(rec); err != nil {
		h.t.Fatal(err)
	}
	return rec
}

// apply delivers records to the given nodes (default: both).
func (h *cluster2) apply(recs []state.Record, to ...int) {
	h.t.Helper()
	if len(to) == 0 {
		for i := range h.nodes {
			to = append(to, i)
		}
	}
	for _, i := range to {
		h.nodes[i].Apply(recs...)
	}
}

func (h *cluster2) pause(to ...int) {
	h.apply([]state.Record{h.sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientPaused})}, to...)
}

// link is the device's invite listing the nodes in the given order.
func (h *cluster2) link(order ...int) string {
	inv := &invite.Invite{RootKey: h.priv.Public().(ed25519.PublicKey), EnrollUUID: enrollUUID, DeviceID: "d-1",
		Token: h.tok, ExpiresAt: h.exp}
	for _, i := range order {
		inv.Nodes = append(inv.Nodes, invite.Node{Address: h.addr(i), Port: 443, PublicKey: h.pubs[i].RealityPublicKey,
			ShortID: "0123456789abcdef", SNI: "www.example.com"})
	}
	link, err := inv.Encode()
	if err != nil {
		h.t.Fatal(err)
	}
	return link
}

func (h *cluster2) client() *Client {
	c, err := New(h.t.TempDir())
	if err != nil {
		h.t.Fatal(err)
	}
	c.SetTunnel(h.net.Tunnel)
	return c
}

// enrolled is a client enrolled through node i only (the invite lists it
// first).
func (h *cluster2) enrolled(i int) *Client {
	h.t.Helper()
	c := h.client()
	if _, err := c.AcceptInvite(h.link(i, 1-i)); err != nil {
		h.t.Fatal(err)
	}
	// Two enrollment tunnels: the check of the link's nodes before
	// enrolling (each node once), then the enrollment.
	if got, other := h.count(i, "enroll"), h.count(1-i, "enroll"); got != 2 || other != 1 {
		h.t.Fatalf("enrollment tunnels to node %d: %d, to the other: %d", i, got, other)
	}
	return c
}

func (h *cluster2) count(i int, class string) int { return h.nodes[i].Tunnels()[class] }

// stored reads the client's state file.
func stateOf(t *testing.T, c *Client) *stored {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// setLastNode rewrites the last working node in the client's state file.
func setLastNode(t *testing.T, c *Client, node string) {
	t.Helper()
	s := stateOf(t, c)
	s.LastNode = node
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.save(s); err != nil {
		t.Fatal(err)
	}
}

func firstServer(t *testing.T, c *Client) string {
	t.Helper()
	pj, err := c.EngineProfile()
	if err != nil {
		t.Fatal(err)
	}
	p, err := profile.Parse([]byte(pj))
	if err != nil {
		t.Fatal(err)
	}
	return p.Servers[0].ID
}

// tunnelTo opens a device tunnel to node i, as the running engine would.
func (h *cluster2) running(c *Client, i int) *tunnelTo {
	h.t.Helper()
	pj, _ := c.EngineProfile()
	p, _ := profile.Parse([]byte(pj))
	for k, srv := range p.Servers {
		if srv.ID == "vless:"+h.ids[i] {
			b, _ := single(p, k).JSON()
			dial, stop, err := h.net.Tunnel(string(b))
			if err != nil {
				h.t.Fatal(err)
			}
			h.t.Cleanup(stop)
			return &tunnelTo{node: h.ids[i], dial: dial}
		}
	}
	h.t.Fatalf("node %d not in the engine profile", i)
	return nil
}

func failingTunnel(node string) *tunnelTo {
	return &tunnelTo{node: node, dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection reset")
	}}
}

// The M2 bug: the app enrolled through the node that is not the first by
// ID. Its requests now go to the node they travel through, the last
// working one first, so the profile refresh works and a pause is seen as
// a pause; the engine starts with that node.
func TestTwoNodesEnrolledThroughSecond(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	if s := stateOf(t, c); s.LastNode != h.ids[1] || s.NodeID != h.ids[1] {
		t.Fatalf("last node %q, node %q", s.LastNode, s.NodeID)
	}
	if got := firstServer(t, c); got != "vless:"+h.ids[1] {
		t.Fatalf("engine starts with %s", got)
	}
	out, err := c.Refresh()
	if err != nil || decodeState(t, out).Status.State != clientapi.StateActive || len(decodeState(t, out).Nodes) != 2 {
		t.Fatalf("refresh: %v %s", err, out)
	}
	if h.count(0, "device") != 0 || h.count(1, "device") != 1 {
		t.Fatalf("device tunnels: %v %v", h.nodes[0].Tunnels(), h.nodes[1].Tunnels())
	}
	// Through the running tunnel: addressed to the engine's node.
	if out, err := c.refresh(context.Background(), h.running(c, 1), false, time.Second*5, ""); err != nil ||
		decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the running tunnel: %v %s", err, out)
	}

	// Paused on the cluster: both nodes drop the credential; the status
	// comes from the node that knows the device.
	h.pause()
	out, err = c.Refresh()
	if err != nil {
		t.Fatalf("refresh while paused: %v", err)
	}
	if st := decodeState(t, out); st.Status != (clientapi.Status{State: clientapi.StatePaused, Reason: clientapi.ReasonClientPaused}) || st.LastError == "" {
		t.Fatalf("paused state: %s", out)
	}
	// The link monitor's probe sees lost access, not "no link".
	if out, err = c.refresh(context.Background(), failingTunnel(h.ids[1]), false, 5*time.Second, ""); err != nil ||
		decodeState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("probe while paused: %v %s", err, out)
	}
}

// unauthorized from a node that does not know the enrollment, and
// wrong_node from another node at the address, send the request on.
func TestTwoNodesNextNode(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	// The last working node does not know the enrollment.
	setLastNode(t, c, h.ids[0])
	if got := firstServer(t, c); got != "vless:"+h.ids[0] {
		t.Fatalf("engine starts with %s", got)
	}
	out, err := c.Refresh()
	if err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh: %v %s", err, out)
	}
	if h.count(0, "device") != 1 || h.count(1, "device") != 1 || stateOf(t, c).LastNode != h.ids[1] {
		t.Fatalf("device tunnels %v %v, last node %s", h.nodes[0].Tunnels(), h.nodes[1].Tunnels(), stateOf(t, c).LastNode)
	}

	// The address of node 0 now leads to node 1: it answers wrong_node to
	// a request named for node 0; the next node answers.
	setLastNode(t, c, h.ids[0])
	h.net.Redirect(h.nodes[0], h.nodes[1])
	if out, err := c.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh with wrong_node: %v %s", err, out)
	}
	if h.count(0, "device") != 1 || h.count(1, "device") != 3 {
		t.Fatalf("device tunnels %v %v", h.nodes[0].Tunnels(), h.nodes[1].Tunnels())
	}
	h.net.Redirect(h.nodes[0], nil)

	// Through a running tunnel to the node that does not know the
	// enrollment: the probe stops there (the node answered, the link
	// works); a refresh asks the other node through a temporary tunnel.
	setLastNode(t, c, h.ids[0])
	via := h.running(c, 0)
	if _, err := c.refresh(context.Background(), via, false, 5*time.Second, ""); !NodeAnswered(err) {
		t.Fatalf("probe through the node without the enrollment: %v", err)
	}
	if h.count(1, "device") != 3 {
		t.Fatal("the probe asked another node")
	}
	if out, err := c.refresh(context.Background(), via, true, 5*time.Second, ""); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh through the node without the enrollment: %v %s", err, out)
	}
	if h.count(1, "device") != 4 {
		t.Fatalf("device tunnels %v", h.nodes[1].Tunnels())
	}

	// Paused, the status asked first of the node that does not know the
	// device: it refuses, the next one says why.
	setLastNode(t, c, h.ids[0])
	h.pause()
	enroll0 := h.count(0, "enroll")
	out, err = c.Refresh()
	if err != nil || decodeState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("refresh while paused: %v %s", err, out)
	}
	if h.count(0, "enroll") != enroll0+1 {
		t.Fatalf("status not asked of node 0 first: %v", h.nodes[0].Tunnels())
	}
}

// The node that knows the enrollment is down (M2 agents do not replicate
// enrollments, docs/M3.md 7.5): the other node lets the device through but
// refuses its requests; the result says the node answered.
func TestTwoNodesEnrollmentNodeDown(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	h.nodes[1].SetDown(true)
	_, err := c.Refresh()
	if !NodeAnswered(err) {
		t.Fatalf("refresh with the enrollment node down: %v", err)
	}
	// The status was asked of both through the enrollment user.
	// (Node 0's first enrollment tunnel was the check before enrolling.)
	if h.count(1, "down") != 2 || h.count(0, "device") != 1 || h.count(0, "enroll") != 2 {
		t.Fatalf("tunnels %v %v", h.nodes[0].Tunnels(), h.nodes[1].Tunnels())
	}
	// Both down: no answer at all.
	h.nodes[0].SetDown(true)
	if _, err := c.Refresh(); err == nil || NodeAnswered(err) {
		t.Fatalf("refresh with both nodes down: %v", err)
	}
	// Back: it works again, and nothing was lost.
	h.nodes[0].SetDown(false)
	h.nodes[1].SetDown(false)
	if out, err := c.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh after the nodes came back: %v %s", err, out)
	}
}

// Nodes disagree about the status (one has not received the pause yet):
// with the device's tunnel failing, lost access from any node wins over
// "active"; if every node says "active", it is a connection problem.
func TestTwoNodesStatusDisagree(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	// The same app enrolls through node 0 too (a retry that reached it):
	// both know the device key.
	inv, _ := profile.ParseInviteLink(h.link(0))
	ep, _ := profile.FromInvite(inv)
	key, _ := c.deviceKey()
	if _, err := c.enroll(inv, ep, key); err != nil {
		t.Fatal(err)
	}
	setLastNode(t, c, h.ids[0])
	_, err := c.refresh(context.Background(), failingTunnel(h.ids[0]), false, 5*time.Second, "")
	if err == nil || NodeAnswered(err) || !strings.Contains(err.Error(), "access is active") {
		t.Fatalf("probe with access active on both: %v", err)
	}
	h.pause(1) // only node 1 has the pause
	out, err := c.refresh(context.Background(), failingTunnel(h.ids[0]), false, 5*time.Second, "")
	if err != nil || decodeState(t, out).Status.State != clientapi.StatePaused {
		t.Fatalf("probe with node 1 paused: %v %s", err, out)
	}
	if h.count(0, "enroll") != 4 || h.count(1, "enroll") != 4 {
		t.Fatalf("tunnels %v %v", h.nodes[0].Tunnels(), h.nodes[1].Tunnels())
	}
}

// Enrollment with a two-node link: an unreachable node is skipped; a
// node's refusal is final, so the next node (which does not know the
// first enrollment) is not asked.
func TestTwoNodesEnroll(t *testing.T) {
	h := newCluster2(t)
	h.nodes[0].SetDown(true)
	c := h.client()
	out, err := c.AcceptInvite(h.link(0, 1))
	if err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("accept with node 0 down: %v %s", err, out)
	}
	// Node 0 fails the check before enrolling and is not asked again.
	if h.count(0, "down") != 1 || h.count(1, "enroll") != 2 || stateOf(t, c).LastNode != h.ids[1] {
		t.Fatalf("tunnels %v %v", h.nodes[0].Tunnels(), h.nodes[1].Tunnels())
	}
	h.nodes[0].SetDown(false)
	if out, err := c.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive || h.count(0, "device") != 0 {
		t.Fatalf("refresh: %v %s %v", err, out, h.nodes[0].Tunnels())
	}

	// Another app with the same link, node 1 listed first: invite_used,
	// node 0 (which would accept: it has not seen the enrollment) is not
	// asked.
	enroll0 := h.count(0, "enroll")
	if _, err := h.client().AcceptInvite(h.link(1, 0)); err == nil || !strings.Contains(err.Error(), clientapi.CodeInviteUsed) {
		t.Fatalf("second app: %v", err)
	}
	// One tunnel to node 0: the check before enrolling, not an enrollment.
	if h.count(0, "enroll") != enroll0+1 {
		t.Fatal("a refusal was taken to the next node")
	}
	// A wrong token: invite_invalid from the first node is final too.
	other := h.client()
	h.tok = []byte("0123456789abcdef0123456789abcdef")
	if _, err := other.AcceptInvite(h.link(1, 0)); err == nil || !strings.Contains(err.Error(), clientapi.CodeInviteInvalid) {
		t.Fatalf("wrong token: %v", err)
	}
	if h.count(0, "enroll") != enroll0+2 {
		t.Fatal("invite_invalid was taken to the next node")
	}
	// Both down: the error says none answered.
	h.nodes[0].SetDown(true)
	h.nodes[1].SetDown(true)
	if _, err := h.client().AcceptInvite(h.link(0, 1)); err == nil || !strings.Contains(err.Error(), "none of the invite's 2 servers answered") {
		t.Fatalf("both down: %v", err)
	}
}

// A state file of an older version has no last working node: the node
// that served the last profile stands in.
func TestStateWithoutLastNode(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	path := filepath.Join(c.dir, stateFile)
	b, _ := os.ReadFile(path)
	var raw map[string]json.RawMessage
	json.Unmarshal(b, &raw)
	if _, ok := raw["last_node"]; !ok {
		t.Fatalf("no last_node in %s", b)
	}
	delete(raw, "last_node")
	b, _ = json.Marshal(raw)
	os.WriteFile(path, b, 0o600)
	c2, _ := New(c.dir)
	c2.SetTunnel(h.net.Tunnel)
	if got := firstServer(t, c2); got != "vless:"+h.ids[1] {
		t.Fatalf("engine starts with %s", got)
	}
	if out, err := c2.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive || h.count(0, "device") != 0 {
		t.Fatalf("refresh: %v %s", err, out)
	}
	// A last working node that is no longer in the profile: ID order.
	setLastNode(t, c2, "gone")
	s := stateOf(t, c2)
	s.NodeID = "gone"
	c2.mu.Lock()
	c2.save(s)
	c2.mu.Unlock()
	if got := firstServer(t, c2); got != "vless:"+h.ids[0] {
		t.Fatalf("engine starts with %s", got)
	}
}

// No node gives the status: every node's reason is reported, so the one
// that tells (the clock of this device is off, from the node that knows
// the device) is not hidden behind the refusal of the node that does
// not know it, which is asked first.
func TestTwoNodesStatusErrorsReported(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	setLastNode(t, c, h.ids[0])
	h.pause()
	c.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	_, err := c.Refresh()
	if err == nil || NodeAnswered(err) {
		t.Fatalf("refresh with the clock off: %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "node "+h.ids[0]+": client api: unauthorized: request not authorized") ||
		!strings.Contains(msg, "node "+h.ids[1]+": client api: unauthorized: request time is off") {
		t.Fatalf("error does not name both nodes' reasons: %v", err)
	}
	var apiErr *clientapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != clientapi.CodeUnauthorized {
		t.Fatalf("errors.As: %v", err)
	}
}

// With one node the message is that node's error, as with M2.
func TestNodeErrorsOneNode(t *testing.T) {
	inner := &clientapi.Error{Code: clientapi.CodeUnauthorized, Message: "request not authorized"}
	err := fmt.Errorf("x: %w", nodeErrors{{"0123456789abcdef", inner}})
	if err.Error() != "x: client api: unauthorized: request not authorized" || !errors.Is(err, inner) {
		t.Fatalf("%v", err)
	}
}

// A node of the link that drops packets (a dial through its tunnel hangs)
// costs the check before enrolling, not a whole call's timeout: the
// enrollment goes to the next node at once.
func TestEnrollSkipsSilentNode(t *testing.T) {
	h := newCluster2(t)
	c := h.client()
	silent := h.addr(0)
	c.SetTunnel(func(pj string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
		p, err := profile.Parse([]byte(pj))
		if err != nil {
			return nil, nil, err
		}
		if p.Servers[0].VLESS.Address == silent {
			return func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}, func() {}, nil
		}
		return h.net.Tunnel(pj)
	})
	old := enrollProbeTimeout
	enrollProbeTimeout = 300 * time.Millisecond
	defer func() { enrollProbeTimeout = old }()
	start := time.Now()
	out, err := c.AcceptInvite(h.link(0, 1))
	if err != nil || decodeState(t, out).Status.State != clientapi.StateActive || stateOf(t, c).LastNode != h.ids[1] {
		t.Fatalf("accept with a silent first node: %v %s", err, out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("enrollment took %s", d)
	}
}

// The pinned server is kept in the state file; refreshes keep it; a
// refresh can ask a given node first (the node the Apple extension runs).
func TestPinnedAndRefreshFrom(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolled(1)
	if p, err := c.Pinned(); err != nil || p != "" {
		t.Fatalf("pin after enrolling: %q %v", p, err)
	}
	pin := "vless:" + h.ids[0]
	if err := c.SetPinned(pin); err != nil {
		t.Fatal(err)
	}
	if out, err := c.RefreshFrom(h.ids[0]); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("refresh from node 0: %v %s", err, out)
	}
	// Node 0 was asked first (these M2 agents do not share the
	// enrollment, so it refused and node 1 served).
	if s := stateOf(t, c); h.count(0, "device") != 1 || s.NodeID != h.ids[1] || s.Pinned != pin {
		t.Fatalf("after refresh from node 0: tunnels %v, node %s, pin %q", h.nodes[0].Tunnels(), s.NodeID, s.Pinned)
	}
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if p, _ := c.Pinned(); p != pin {
		t.Fatalf("pin after refresh: %q", p)
	}
	if err := c.SetPinned(""); err != nil {
		t.Fatal(err)
	}
	if p, _ := c.Pinned(); p != "" {
		t.Fatalf("automatic again: %q", p)
	}
	if err := h.client().SetPinned(pin); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("pin without enrollment: %v", err)
	}
}
