package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// rerootNode moves node i of the cluster to the root priv, with its
// records re-signed (as "kvn admin recover" does through root access).
func (h *cluster2) rerootNode(i int, priv ed25519.PrivateKey) {
	h.t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	a := h.nodes[i].Agent()
	carry, _ := model.Reroot(a.Replica().Records(), a.Replica().ClusterID(), string(state.KeyIDOf(pub)))
	clock := state.NewClock()
	for k := range carry {
		carry[k].Version = clock.Now()
		carry[k].Sign(priv)
	}
	h.nodes[i].Reroot(pub, carry)
}

// enrolledBoth is a client enrolled through node 0 whose enrollment node
// 1 knows too (the observation a round between M3.3 agents brings).
func (h *cluster2) enrolledBoth() *Client {
	h.t.Helper()
	c := h.enrolled(0)
	if n, rej := h.nodes[1].Agent().AcceptObs(h.nodes[0].Agent().Obs("d-1")); n != 1 || len(rej) != 0 {
		h.t.Fatalf("observation to node 1: %d %+v", n, rej)
	}
	return c
}

func newRoot(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func clusterOf(t *testing.T, c *Client) string {
	t.Helper()
	s, err := c.State()
	if err != nil {
		t.Fatal(err)
	}
	return decodeState(t, s).ClusterID
}

// The cluster moves to a new root one node at a time (docs/M3.md, 5.7):
// with two active nodes the app follows only when the second node
// announces the same root; meanwhile it keeps working under the old root
// with no error, also when the moved node is the only one answering.
func TestRootChangeTwoNodesAgree(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolledBoth()
	oldCID := h.rep.ClusterID()
	pub, priv := newRoot(t)
	newCID := string(state.KeyIDOf(pub))

	h.rerootNode(0, priv)
	setLastNode(t, c, h.ids[0])
	out, err := c.Refresh()
	if err != nil {
		t.Fatalf("refresh with one node moved: %v", err)
	}
	if st := decodeState(t, out); st.ClusterID != oldCID || st.Status.State != clientapi.StateActive {
		t.Fatalf("state with one node moved: %s", out)
	}
	s := stateOf(t, c)
	if len(s.PendingRoots) != 1 || s.PendingRoots[0].NodeID != h.ids[0] {
		t.Fatalf("pending announcements: %+v", s.PendingRoots)
	}
	// The not yet moved node served the profile under the old root.
	if s.LastNode != h.ids[1] {
		t.Fatalf("last node %s", s.LastNode)
	}
	// Only the moved node answers: no error either, still the old root.
	h.nodes[1].SetDown(true)
	setLastNode(t, c, h.ids[0])
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != oldCID {
		t.Fatalf("refresh with only the moved node: %v %s", err, out)
	}
	h.nodes[1].SetDown(false)

	// The second node moves to the same root: the app follows.
	h.rerootNode(1, priv)
	out, err = c.Refresh()
	if err != nil {
		t.Fatalf("refresh with both nodes moved: %v", err)
	}
	st := decodeState(t, out)
	if st.ClusterID != newCID || st.RootChangedAt == nil || st.Status.State != clientapi.StateActive {
		t.Fatalf("after the second announcement: %s", out)
	}
	if s := stateOf(t, c); len(s.PendingRoots) != 0 || len(s.RetiredRoots) != 1 {
		t.Fatalf("after the change: pending %d, retired %d", len(s.PendingRoots), len(s.RetiredRoots))
	}
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != newCID {
		t.Fatalf("refresh under the new root: %v %s", err, out)
	}
}

// The same node announcing twice is still one node.
func TestRootChangeSameNodeTwice(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolledBoth()
	oldCID := h.rep.ClusterID()
	_, priv := newRoot(t)
	h.rerootNode(0, priv)
	h.nodes[1].SetDown(true)
	for i := range 3 {
		setLastNode(t, c, h.ids[0])
		if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != oldCID {
			t.Fatalf("refresh %d: %v %s", i, err, out)
		}
	}
	if s := stateOf(t, c); len(s.PendingRoots) != 1 {
		t.Fatalf("pending announcements: %+v", s.PendingRoots)
	}
}

// Two nodes announcing different roots: neither is followed; once one of
// them announces the other's root, it is.
func TestRootChangeDifferentRoots(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolledBoth()
	oldCID := h.rep.ClusterID()
	pub1, priv1 := newRoot(t)
	_, priv2 := newRoot(t)
	h.rerootNode(0, priv1)
	h.rerootNode(1, priv2)
	for _, first := range []int{0, 1, 0} {
		setLastNode(t, c, h.ids[first])
		if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != oldCID {
			t.Fatalf("refresh with two different roots: %v %s", err, out)
		}
	}
	if s := stateOf(t, c); len(s.PendingRoots) != 2 {
		t.Fatalf("pending announcements: %+v", s.PendingRoots)
	}
	// Node 2 is moved again, to node 1's root (the admin redid it).
	h.rerootNode(1, priv1)
	setLastNode(t, c, h.ids[1])
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != string(state.KeyIDOf(pub1)) {
		t.Fatalf("after agreeing: %v %s", err, out)
	}
}

// The first announcement survives a restart of the app.
func TestRootChangeRestartBetween(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolledBoth()
	dir := c.dir
	pub, priv := newRoot(t)
	h.rerootNode(0, priv)
	setLastNode(t, c, h.ids[0])
	h.nodes[1].SetDown(true)
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	h.nodes[1].SetDown(false)
	h.rerootNode(1, priv)
	// A new process of the app, on the same state.
	c2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetTunnel(h.net.Tunnel)
	setLastNode(t, c2, h.ids[1])
	if out, err := c2.Refresh(); err != nil || decodeState(t, out).ClusterID != string(state.KeyIDOf(pub)) {
		t.Fatalf("after a restart: %v %s", err, out)
	}
}

// With one active node under the current root (the other excluded) the
// first announcement is followed, as before.
func TestRootChangeOneActiveNode(t *testing.T) {
	h := newCluster2(t)
	c := h.enrolledBoth()
	// Node 2 is excluded from subscriptions.
	a := h.nodes[1].Agent()
	rec, _ := a.Replica().Get(model.KindNode, h.ids[1])
	e, _ := model.Decode(rec)
	n := *e.(*model.Node)
	n.Status = model.NodeExcluded
	h.apply([]state.Record{h.sign(model.KindNode, h.ids[1], n)})
	if _, err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	pub, priv := newRoot(t)
	h.rerootNode(0, priv)
	setLastNode(t, c, h.ids[0])
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != string(state.KeyIDOf(pub)) {
		t.Fatalf("with one active node: %v %s", err, out)
	}
	if clusterOf(t, c) != string(state.KeyIDOf(pub)) {
		t.Fatal("state not moved")
	}
}

// While one node's announcement waits for a second, a node still on the
// current root that comes earlier in the order does not end the refresh:
// the remaining nodes are asked too, and a second moved node confirms
// (docs/M3.md, 7.8). With no confirmation the profile under the current
// root counts, as before.
func TestRootChangeConfirmedPastAnOldNode(t *testing.T) {
	h := newClusterN(t, 3)
	c := h.enrolled(0)
	for _, i := range []int{1, 2} {
		if n, rej := h.nodes[i].Agent().AcceptObs(h.nodes[0].Agent().Obs("d-1")); n != 1 || len(rej) != 0 {
			t.Fatalf("observation to node %d: %d %+v", i, n, rej)
		}
	}
	oldCID := h.rep.ClusterID()
	pub, priv := newRoot(t)
	h.rerootNode(0, priv)
	setLastNode(t, c, h.ids[0])
	if out, err := c.Refresh(); err != nil || decodeState(t, out).ClusterID != oldCID {
		t.Fatalf("one node moved: %v %s", err, out)
	}
	if s := stateOf(t, c); len(s.PendingRoots) != 1 || s.LastNode != h.ids[1] {
		t.Fatalf("after one announcement: pending %+v, last node %s", s.PendingRoots, s.LastNode)
	}
	// Node 2 moves too; node 1, still on the old root, comes before it.
	h.rerootNode(2, priv)
	setLastNode(t, c, h.ids[0])
	out, err := c.Refresh()
	if err != nil {
		t.Fatal(err)
	}
	if st := decodeState(t, out); st.ClusterID != string(state.KeyIDOf(pub)) || st.RootChangedAt == nil {
		t.Fatalf("not followed past the old node: %s", out)
	}
}
