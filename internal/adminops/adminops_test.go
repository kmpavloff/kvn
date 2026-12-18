package adminops

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"kvn/internal/admin"
	"kvn/internal/model"
	"kvn/internal/provision"
)

func TestAgentBinaryFromDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "kvn-agent-linux-amd64"), []byte("plain"), 0o644)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("zipped"))
	zw.Close()
	os.WriteFile(filepath.Join(dir, "kvn-agent-linux-arm64.gz"), gz.Bytes(), 0o644)
	if b, err := AgentBinaryFromDir(dir, "amd64"); err != nil || string(b) != "plain" {
		t.Fatalf("plain: %q %v", b, err)
	}
	if b, err := AgentBinaryFromDir(dir, "arm64"); err != nil || string(b) != "zipped" {
		t.Fatalf("gz: %q %v", b, err)
	}
	_, err := AgentBinaryFromDir(t.TempDir(), "arm64")
	if CodeOf(err) != CodeAgentBinary {
		t.Fatalf("missing: %v (code %q)", err, CodeOf(err))
	}
	os.WriteFile(filepath.Join(dir, "kvn-agent-linux-riscv64.gz"), []byte("not gzip"), 0o644)
	if _, err := AgentBinaryFromDir(dir, "riscv64"); err == nil {
		t.Fatal("corrupt gz accepted")
	}
}

func TestCodeOf(t *testing.T) {
	for err, want := range map[error]string{
		errorf(CodeNotFound, "x"):                                        CodeNotFound,
		fmt.Errorf("step: %w", errorf(CodeXrayUnavailable, "x")):         CodeXrayUnavailable,
		admin.ErrNotInitialized:                                          CodeNotInitialized,
		fmt.Errorf("admin: /x %w", admin.ErrAlreadyInitialized):          CodeAlreadyInitialized,
		fmt.Errorf("connect: %w", provision.ErrRootLoginRejected):        CodeSSHAuth,
		fmt.Errorf("records: %w", provision.ErrForeignCluster):           CodeForeignCluster,
		errors.New("ssh: handshake failed: ssh: unable to authenticate"): CodeSSHAuth,
		errors.New("something else"):                                     "",
	} {
		if got := CodeOf(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// Messages are the CLI's: a coded error prints as the wrapped one.
func TestErrorMessage(t *testing.T) {
	e := errorf(CodeClientRevoked, "client is revoked")
	if e.Error() != "client is revoked" {
		t.Fatal(e.Error())
	}
}

// Concurrent changes of the local state are serialized: none is lost.
func TestConcurrentClientAdds(t *testing.T) {
	h := &admin.Home{Dir: t.TempDir()}
	a := New(h)
	if _, err := a.CreateCluster(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.ClientAdd(context.Background(), fmt.Sprintf("c%d", i), Limits{}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	list, err := a.ClientList(context.Background())
	if err != nil || len(list) != 20 {
		t.Fatalf("%d clients, %v", len(list), err)
	}
	if !strings.HasPrefix(list[0].ID, "c-") {
		t.Fatal(list[0].ID)
	}
}

// ClusterRename signs a new cluster settings record (keeping the
// enrollment user) and the home's configuration follows; bad names are
// refused before anything is signed.
func TestClusterRename(t *testing.T) {
	h := &admin.Home{Dir: t.TempDir()}
	a := New(h)
	ctx := context.Background()
	if _, err := a.ClusterRename(ctx, "x"); CodeOf(err) != CodeNotInitialized {
		t.Fatalf("rename without a cluster: %v", err)
	}
	if _, err := a.CreateCluster(ctx, "fam"); err != nil {
		t.Fatal(err)
	}
	// An invite makes the cluster record with the enrollment user.
	if _, err := a.ClientAdd(ctx, "alice", Limits{}); err != nil {
		t.Fatal(err)
	}
	rep, _ := h.Replica()
	before, _ := model.NewView(rep)
	for _, bad := range []string{"", " x", "x\n", strings.Repeat("ю", 17)} {
		if _, err := a.ClusterRename(ctx, bad); CodeOf(err) != CodeBadRequest {
			t.Fatalf("rename to %q: %v", bad, err)
		}
	}
	info, err := a.ClusterRename(ctx, "Дом")
	if err != nil || info.Name != "Дом" {
		t.Fatalf("rename: %+v %v", info, err)
	}
	if cfg, _ := h.Config(); cfg.ClusterName != "Дом" {
		t.Fatalf("config: %+v", cfg)
	}
	rep, _ = h.Replica()
	v, _ := model.NewView(rep)
	if v.ClusterName != "Дом" || (before.Cluster != nil && before.Cluster.Enrollment != nil &&
		(v.Cluster.Enrollment == nil || v.Cluster.Enrollment.VLESSUUID != before.Cluster.Enrollment.VLESSUUID)) {
		t.Fatalf("cluster record: %+v", v.Cluster)
	}
	if info, err := a.ClusterState(ctx); err != nil || info.Name != "Дом" {
		t.Fatalf("state: %+v %v", info, err)
	}
}
