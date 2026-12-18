package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/secret"
)

func openAccesses(t *testing.T, dir string, tunnel tunnelFunc) *Accesses {
	t.Helper()
	a, err := OpenAccesses(dir, secret.Plain{}, func(d string) KeyStore { return &FileKeyStore{Dir: d} })
	if err != nil {
		t.Fatal(err)
	}
	if tunnel != nil {
		a.SetTunnel(tunnel)
	}
	return a
}

// An accept whose answer was lost (the node enrolled the key) is retried
// with the same link: the pending access's device key is reused, so the
// node gives the same answer instead of invite_used. A different invite
// meanwhile drops the pending directory.
func TestAccessesPendingRetry(t *testing.T) {
	h1, h2 := newHarness(t), newHarness(t)
	link1, link2 := h1.setup(model.ClientActive), h2.setup(model.ClientActive)
	dir := t.TempDir()
	a := openAccesses(t, dir, routeTo(h1, h2))
	lose := true
	h1.tamper = func(path string, body []byte) []byte {
		if lose && path == clientapi.PathEnroll {
			return []byte("{")
		}
		return body
	}
	if _, _, err := a.Accept(link1); err == nil {
		t.Fatal("accept with a lost answer went through")
	}
	if l, _ := a.List(); len(l) != 0 {
		t.Fatalf("a failed accept added an access: %+v", l)
	}
	x, _ := a.readIndex()
	if x.Pending == nil {
		t.Fatal("no pending access")
	}
	pending := x.Pending.ID
	key, _ := os.ReadFile(filepath.Join(dir, pending, "device.key"))
	if len(key) == 0 {
		t.Fatal("pending access without a key")
	}
	// Reopened (an app restart) the pending directory stays.
	a = openAccesses(t, dir, routeTo(h1, h2))
	lose = false
	id, out, err := a.Accept(link1)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if id != pending || decodeState(t, out).Status.State != clientapi.StateActive {
		t.Fatalf("retry: %s %s", id, out)
	}
	if k, _ := os.ReadFile(filepath.Join(dir, id, "device.key")); !bytes.Equal(k, key) {
		t.Fatal("the retry used another key")
	}
	if x, _ := a.readIndex(); x.Pending != nil || x.Active != id || len(x.Accesses) != 1 {
		t.Fatalf("index after retry: %+v", x)
	}

	// Another pending accept is replaced by the next different invite.
	h2.tamper = func(path string, body []byte) []byte {
		if path == clientapi.PathEnroll {
			return []byte("{")
		}
		return body
	}
	a.Accept(link2)
	x, _ = a.readIndex()
	stale := x.Pending.ID
	h3 := newHarness(t)
	link3 := h3.setup(model.ClientActive)
	a.SetTunnel(routeTo(h1, h2, h3))
	id3, _, err := a.Accept(link3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, stale)); !os.IsNotExist(err) {
		t.Fatalf("stale pending directory kept: %v", err)
	}
	if l, _ := a.List(); len(l) != 2 || l[1].ID != id3 || !l[1].Active {
		t.Fatalf("list: %+v", l)
	}
	k1, _ := l0(t, a).DeviceKeyID()
	k3, _ := mustGet(t, a, id3).DeviceKeyID()
	if k1 == k3 {
		t.Fatal("two accesses share a device key")
	}
}

func l0(t *testing.T, a *Accesses) *Client {
	t.Helper()
	l, err := a.List()
	if err != nil || len(l) == 0 {
		t.Fatalf("list: %v", err)
	}
	return l[0].Client
}

func mustGet(t *testing.T, a *Accesses, id string) *Client {
	t.Helper()
	c, err := a.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A removed access is gone at once: a refresh that ran meanwhile cannot
// write it back; a directory left by a removal interrupted after the
// index was written is deleted at the next open.
func TestAccessesRemove(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	dir := t.TempDir()
	a := openAccesses(t, dir, h.tunnel)
	id, _, err := a.Accept(link)
	if err != nil {
		t.Fatal(err)
	}
	c := mustGet(t, a, id)
	if active, err := a.Remove(id); err != nil || active != "" {
		t.Fatalf("remove: %q %v", active, err)
	}
	if _, err := c.Refresh(); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("refresh of a removed access: %v", err)
	}
	if err := c.SetPinned("x"); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("pin of a removed access: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, id)); !os.IsNotExist(err) {
		t.Fatalf("directory kept: %v", err)
	}
	if _, _, err := a.Active(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("active after removing the last: %v", err)
	}
	if _, err := a.Remove(id); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("remove twice: %v", err)
	}
	// An orphan (as a crash after the index write leaves it).
	orphan := filepath.Join(dir, "a-0123456789ab")
	os.MkdirAll(orphan, 0o700)
	os.WriteFile(filepath.Join(orphan, "state.json"), []byte("{}"), 0o600)
	other := filepath.Join(dir, "not-an-access")
	os.MkdirAll(other, 0o700)
	openAccesses(t, dir, nil)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan kept: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("a directory that is no access was deleted: %v", err)
	}
}

// A damaged index is storage damage for every reader, never an empty
// list; a new invite rebuilds it from the access directories (nothing is
// lost) and adds its access.
func TestAccessesDamagedIndex(t *testing.T) {
	h1, h2 := newHarness(t), newHarness(t)
	link1, link2 := h1.setup(model.ClientActive), h2.setup(model.ClientActive)
	dir := t.TempDir()
	a := openAccesses(t, dir, routeTo(h1, h2))
	id1, _, err := a.Accept(link1)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, IndexFile), []byte("{not json"), 0o600)
	a = openAccesses(t, dir, routeTo(h1, h2))
	if _, err := os.Stat(filepath.Join(dir, id1)); err != nil {
		t.Fatalf("an access was deleted with a damaged index: %v", err)
	}
	if _, err := a.List(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("list: %v", err)
	}
	if _, _, err := a.Active(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("active: %v", err)
	}
	id2, _, err := a.Accept(link2)
	if err != nil {
		t.Fatal(err)
	}
	l, err := a.List()
	if err != nil || len(l) != 2 || l[0].ID != id1 || l[1].ID != id2 || !l[1].Active {
		t.Fatalf("after the rebuild: %+v %v", l, err)
	}
}

// MigrateSingle moves the access of a format 2 directory (also when run
// again after stopping at any step) and drops a lone device key.
func TestMigrateSingle(t *testing.T) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	for stop := 1; stop <= 4; stop++ {
		if stop > 1 {
			link, _ = h.reset("d-1") // each installation its own invite
		}
		dir := t.TempDir()
		c := h.newClient(dir)
		if _, err := c.AcceptInvite(link); err != nil {
			t.Fatal(err)
		}
		if err := c.SetPinned("vless:" + h.nodeID); err != nil {
			t.Fatal(err)
		}
		st, _ := os.ReadFile(filepath.Join(dir, stateFile))
		key, _ := os.ReadFile(filepath.Join(dir, deviceKeyFile))
		calls := 0
		err := MigrateSingle(dir, secret.Plain{}, func(string) error {
			if calls++; calls == stop {
				return errors.New("crash")
			}
			return nil
		})
		if stop <= 3 && err == nil {
			t.Fatalf("stop %d: no failure", stop)
		}
		if err := MigrateSingle(dir, secret.Plain{}, nil); err != nil {
			t.Fatal(err)
		}
		a := openAccesses(t, dir, h.tunnel)
		l, err := a.List()
		if err != nil || len(l) != 1 || !l[0].Active {
			t.Fatalf("stop %d: list %+v %v", stop, l, err)
		}
		ad := filepath.Join(dir, l[0].ID)
		if b, _ := os.ReadFile(filepath.Join(ad, stateFile)); !bytes.Equal(b, st) {
			t.Fatalf("stop %d: state changed", stop)
		}
		if b, _ := os.ReadFile(filepath.Join(ad, deviceKeyFile)); !bytes.Equal(b, key) {
			t.Fatalf("stop %d: key changed", stop)
		}
		if p, _ := l[0].Client.Pinned(); p != "vless:"+h.nodeID {
			t.Fatalf("stop %d: pin %q", stop, p)
		}
		// The node knows the same key: the refresh works.
		if out, err := l[0].Client.Refresh(); err != nil || decodeState(t, out).Status.State != clientapi.StateActive {
			t.Fatalf("stop %d: refresh %v", stop, err)
		}
		if exists(filepath.Join(dir, stateFile)) || exists(filepath.Join(dir, deviceKeyFile)) {
			t.Fatalf("stop %d: old files left", stop)
		}
	}
	// A key without a state (an accept that never succeeded).
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, deviceKeyFile), make([]byte, 32), 0o600)
	if err := MigrateSingle(dir, secret.Plain{}, nil); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, deviceKeyFile)) || exists(filepath.Join(dir, IndexFile)) {
		t.Fatal("lone key not dropped, or an access made of it")
	}
	// Nothing to move.
	if err := MigrateSingle(t.TempDir(), secret.Plain{}, nil); err != nil {
		t.Fatal(err)
	}
}
