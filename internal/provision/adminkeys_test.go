package provision

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kvn/internal/sshx"
)

func adminLine(t *testing.T, comment string) string {
	t.Helper()
	_, line, err := sshx.GenerateKey(comment)
	if err != nil {
		t.Fatal(err)
	}
	l, err := AdminKeyLine(string(line), comment)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// The admin device keys in root's authorized_keys follow the records
// (docs/ADMINS.md, 4.3): missing ones are added, other kvn-admin lines
// removed; the key of this login, the cluster keys and every line that is
// not kvn's stay, byte for byte, in their order; the file is replaced
// atomically with mode 0600, and not at all when nothing changes.
func TestSyncAdminKeys(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), ".ssh")
	path := filepath.Join(dir, "authorized_keys")
	root := adminLine(t, "kvn-cluster-0123456789abcdef")
	otherCluster := adminLine(t, "kvn-cluster-fedcba9876543210")
	coOwner := adminLine(t, "kvn-admin-1111111111111111")
	revoked := adminLine(t, "kvn-admin-2222222222222222")
	added := adminLine(t, "kvn-admin-3333333333333333")
	_, hoster, _ := sshx.GenerateKey("hoster@panel")
	withOpts := `from="10.0.0.1" ` + revoked
	content := strings.Join([]string{string(hoster), "# a comment", root, revoked, "", withOpts, otherCluster, coOwner, "ssh-rsa AAAAB3Nza kvn-admin-not-ours trailing"}, "\n") + "\n"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(content), 0o644)

	sync := func(current string, admins ...string) (int, int, error) {
		return reconcileKeys(ctx, localShell{}, path, []byte(current), admins, false)
	}
	a, r, err := sync(root, coOwner, added)
	if err != nil || a != 1 || r != 2 {
		t.Fatalf("sync: +%d -%d %v", a, r, err)
	}
	want := []string{string(hoster), "# a comment", root, "", otherCluster, coOwner, "ssh-rsa AAAAB3Nza kvn-admin-not-ours trailing", added}
	if got := lines(t, path); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("authorized_keys now:\n%s", strings.Join(got, "\n"))
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Nothing to do: the file is not replaced.
	fi1, _ := os.Stat(path)
	if a, r, err := sync(root, coOwner, added); err != nil || a != 0 || r != 0 {
		t.Fatalf("second run: +%d -%d %v", a, r, err)
	}
	if fi2, _ := os.Stat(path); !os.SameFile(fi1, fi2) {
		t.Fatal("file replaced without a change")
	}
	if m, _ := filepath.Glob(path + ".*"); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}

	// The key of this login is never removed, even when the records no
	// longer list it (a co-owner whose permission was overwritten).
	if a, r, err := sync(coOwner); err != nil || a != 0 || r != 1 {
		t.Fatalf("own key: +%d -%d %v", a, r, err)
	}
	got := strings.Join(lines(t, path), "\n")
	if !strings.Contains(got, coOwner) || strings.Contains(got, added) || !strings.Contains(got, root) || !strings.Contains(got, otherCluster) {
		t.Fatalf("after a sync by the co-owner:\n%s", got)
	}

	// Refused, and nothing changed, when the key of this login is not in
	// the file (it would lock the admin out), or a line is not kvn's form.
	before, _ := os.ReadFile(path)
	if _, _, err := sync(revoked, coOwner); err == nil || !strings.Contains(err.Error(), "not in authorized_keys") {
		t.Fatalf("without the current key: %v", err)
	}
	for name, bad := range map[string]string{
		"options":  withOpts,
		"comment":  strings.Replace(coOwner, "kvn-admin-", "me@", 1),
		"newline":  coOwner + "\n" + root,
		"rsa":      "ssh-rsa AAAAB3NzaC1yc2E kvn-admin-1111111111111111",
		"trailing": coOwner + " x",
		"quote":    coOwner + "'",
	} {
		if _, _, err := sync(root, bad); err == nil {
			t.Errorf("%s: accepted %q", name, bad)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("file changed by a refused run")
	}

	// A missing file: created with the admin lines, but only with the key
	// of this login in it (it is not, here: refused).
	os.Remove(path)
	if _, _, err := sync(root, coOwner); err == nil {
		t.Fatal("ran on an empty file")
	}
}

// Root recovery removes the other cluster keys and the admin device keys
// of the old cluster, but keeps the admin keys of the new one.
func TestRemoveOtherClusterKeysAdmins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	keep := adminLine(t, "kvn-cluster-0123456789abcdef")
	old := adminLine(t, "kvn-cluster-fedcba9876543210")
	oldAdmin := adminLine(t, "kvn-admin-1111111111111111")
	newAdmin := adminLine(t, "kvn-admin-2222222222222222")
	_, mine, _ := sshx.GenerateKey("me@laptop")
	os.WriteFile(path, []byte(strings.Join([]string{string(mine), old, oldAdmin, keep, newAdmin}, "\n")+"\n"), 0o600)
	n, err := removeOtherClusterKeys(context.Background(), localShell{}, path, []byte(keep), []string{newAdmin})
	if err != nil || n != 2 {
		t.Fatalf("removed %d: %v", n, err)
	}
	if got := strings.Join(lines(t, path), "\n"); got != strings.Join([]string{string(mine), keep, newAdmin}, "\n") {
		t.Fatalf("authorized_keys now:\n%s", got)
	}
	// The kept line must be a cluster key.
	if _, err := removeOtherClusterKeys(context.Background(), localShell{}, path, []byte(newAdmin), nil); err == nil {
		t.Fatal("kept an admin device key as the cluster key")
	}
}

func TestAdminKeyLine(t *testing.T) {
	_, line, _ := sshx.GenerateKey("kvn-admin-1111111111111111")
	got, err := AdminKeyLine(string(line), "kvn-admin-1111111111111111")
	if err != nil || got != string(line) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := AdminKeyLine(string(line), "kvn-admin-2222222222222222"); err == nil {
		t.Fatal("another comment accepted")
	}
	if _, err := AdminKeyLine(string(line), "root@x"); err == nil {
		t.Fatal("not a kvn comment accepted")
	}
}

// Random files and wanted sets: the lines that are not kvn's keep their
// order and bytes, the key of the login stays, the kvn-admin lines are
// exactly the wanted ones (and the login's), the cluster keys stay.
func TestSyncAdminKeysRandom(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(1, 2))
	var pool []string
	for i := range 6 {
		pool = append(pool, adminLine(t, fmt.Sprintf("kvn-admin-%016x", i)))
	}
	cluster := adminLine(t, "kvn-cluster-0123456789abcdef")
	other := adminLine(t, "kvn-cluster-fedcba9876543210")
	foreign := []string{"# hoster", "", `command="/bin/false" ` + pool[0], "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@x"}
	for run := range 30 {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		var in []string
		for _, l := range append(append([]string{cluster, other}, pool...), foreign...) {
			if rng.IntN(2) == 0 {
				in = append(in, l)
			}
		}
		rng.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
		current := cluster
		if rng.IntN(2) == 0 {
			current = pool[rng.IntN(len(pool))]
		}
		if !slices.Contains(in, current) {
			in = append(in, current)
		}
		var want []string
		for _, l := range pool {
			if rng.IntN(2) == 0 {
				want = append(want, l)
			}
		}
		os.WriteFile(path, []byte(strings.Join(in, "\n")+"\n"), 0o600)
		if _, _, err := reconcileKeys(ctx, localShell{}, path, []byte(current), want, false); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		got := lines(t, path)
		isAdmin := func(l string) bool {
			f := strings.Fields(l)
			return len(f) > 0 && strings.HasPrefix(f[len(f)-1], "kvn-admin-")
		}
		var keptIn, keptOut []string
		for _, l := range in {
			if !isAdmin(l) {
				keptIn = append(keptIn, l)
			}
		}
		for _, l := range got {
			if !isAdmin(l) {
				keptOut = append(keptOut, l)
			}
		}
		if !slices.Equal(keptIn, keptOut) {
			t.Fatalf("run %d: other lines changed:\n%q\n%q", run, keptIn, keptOut)
		}
		if !slices.Contains(got, current) {
			t.Fatalf("run %d: the login's key is gone", run)
		}
		wantSet := map[string]bool{}
		for _, l := range want {
			wantSet[l] = true
		}
		if isAdmin(current) {
			wantSet[current] = true
		}
		gotSet := map[string]bool{}
		for _, l := range got {
			if isAdmin(l) {
				gotSet[l] = true
			}
		}
		if fmt.Sprint(gotSet) != fmt.Sprint(wantSet) {
			t.Fatalf("run %d: admin lines %v, want %v", run, gotSet, wantSet)
		}
	}
}
