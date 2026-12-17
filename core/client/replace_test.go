package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kvn/core/profile"
	"kvn/internal/clientapi"
	"kvn/internal/model"
)

// routeTo routes a temporary tunnel to the harness whose node the
// profile's first server is (by its Reality key); other nodes cannot be
// reached.
func routeTo(hs ...*harness) tunnelFunc {
	return func(pj string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
		p, err := profile.Parse([]byte(pj))
		if err != nil {
			return nil, nil, err
		}
		for _, h := range hs {
			if pub, _ := h.a.Identity().Public(); p.Servers[0].VLESS.PublicKey == pub.RealityPublicKey {
				return h.tunnel(pj)
			}
		}
		return nil, nil, errors.New("node unreachable")
	}
}

// Access that still works is replaced only with ReplaceWithInvite, and
// only after the new enrollment succeeded: a refused or unreachable one
// leaves the state file and the device key as they were.
func TestReplaceWorkingAccess(t *testing.T) {
	h1, h2 := newHarness(t), newHarness(t)
	link1, link2 := h1.setup(model.ClientActive), h2.setup(model.ClientActive)
	dir := t.TempDir()
	c := h1.newClient(dir)
	c.tunnel = routeTo(h1, h2)
	if _, err := c.AcceptInvite(link1); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPinned("vless:" + h1.nodeID); err != nil {
		t.Fatal(err)
	}
	stateFile, keyFile := filepath.Join(dir, stateFile), filepath.Join(dir, "device.key")
	oldState, _ := os.ReadFile(stateFile)
	oldKey, _ := os.ReadFile(keyFile)
	intact := func(what string) {
		t.Helper()
		if s, _ := os.ReadFile(stateFile); !bytes.Equal(s, oldState) {
			t.Fatalf("%s: the state file changed", what)
		}
		if k, _ := os.ReadFile(keyFile); !bytes.Equal(k, oldKey) {
			t.Fatalf("%s: the device key changed", what)
		}
		out, err := c.Refresh()
		if err != nil || decodeState(t, out).ClusterID != h1.rep.ClusterID() || decodeState(t, out).Status.State != clientapi.StateActive {
			t.Fatalf("%s: old access: %v %s", what, err, out)
		}
		oldState, _ = os.ReadFile(stateFile) // the refresh saved it
	}

	// By default working access is refused, before any node is asked.
	before := h2.tunnels["enroll"]
	if _, err := c.AcceptInvite(link2); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("accept over working access: %v", err)
	}
	if h2.tunnels["enroll"] != before {
		t.Fatal("the refused accept contacted the node")
	}
	intact("default accept")

	// The node refuses the new invite (a wrong token).
	tok, _ := model.NewInviteToken()
	if _, err := c.ReplaceWithInvite(h2.link("d-1", tok, time.Now().Add(time.Hour).Truncate(time.Second).UTC())); err == nil ||
		!strings.Contains(err.Error(), clientapi.CodeInviteInvalid) {
		t.Fatalf("replace with a refused invite: %v", err)
	}
	intact("refused replace")

	// The new network cannot be reached.
	c.tunnel = routeTo(h1)
	if _, err := c.ReplaceWithInvite(link2); err == nil {
		t.Fatal("replace through an unreachable node")
	}
	intact("unreachable replace")

	// It works: the new network's profile, the old one's servers and pin
	// forgotten, the same device key.
	c.tunnel = routeTo(h1, h2)
	out, err := c.ReplaceWithInvite(link2)
	if err != nil {
		t.Fatal(err)
	}
	st := decodeState(t, out)
	if st.ClusterID != h2.rep.ClusterID() || st.Status.State != clientapi.StateActive || len(st.Nodes) != 1 || st.Nodes[0].ID != h2.nodeID {
		t.Fatalf("after replace: %s", out)
	}
	if p, _ := c.Pinned(); p != "" {
		t.Fatalf("the old network's pin kept: %q", p)
	}
	if k, _ := os.ReadFile(keyFile); !bytes.Equal(k, oldKey) {
		t.Fatal("the device key changed")
	}
	v1, _ := model.NewView(h1.rep)
	v2, _ := model.NewView(h2.rep)
	ep, err := c.EngineProfile()
	if err != nil || !strings.Contains(ep, v2.Devices["d-1"].VLESSUUID) || strings.Contains(ep, v1.Devices["d-1"].VLESSUUID) {
		t.Fatalf("engine profile after replace: %v", err)
	}
	devTunnels := h2.tunnels["device"]
	if out, err = c.Refresh(); err != nil || decodeState(t, out).ClusterID != h2.rep.ClusterID() || h2.tunnels["device"] != devTunnels+1 {
		t.Fatalf("refresh after replace: %v %s", err, out)
	}
	// The new access is working access too.
	if _, err := c.AcceptInvite(link1); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("accept over the new access: %v", err)
	}
}
