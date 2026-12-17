package provision

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kvn/internal/agent"
	"kvn/internal/sshx"
)

// localShell runs commands with the local sh, like an SSH session would.
type localShell struct{}

func (localShell) Run(ctx context.Context, cmd string, stdin io.Reader) (string, error) {
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr, c.Stdin = &out, &errb, stdin
	err := c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), &sshx.ExitError{Cmd: cmd, Status: ee.ExitCode(), Stderr: errb.String()}
	}
	return out.String(), err
}

func TestRemoveOtherClusterKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	_, keep, _ := sshx.GenerateKey("kvn-cluster-newadmin")
	_, old, _ := sshx.GenerateKey("kvn-cluster-oldroot")
	_, mine, _ := sshx.GenerateKey("me@laptop")
	content := string(mine) + "\n" + string(old) + "\n" + `from="10.0.0.1" ` + string(old) + "\n" + string(keep) + "\n"
	os.WriteFile(path, []byte(content), 0o600)
	n, err := removeOtherClusterKeys(context.Background(), localShell{}, path, keep, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("removed %d lines, want 2", n)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(mine)+"\n"+string(keep)+"\n" {
		t.Fatalf("authorized_keys now:\n%s", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Idempotent.
	if n, err := removeOtherClusterKeys(context.Background(), localShell{}, path, keep, nil); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}
	// Refuses to run if the current key is not there (it would lock the
	// admin out).
	_, other, _ := sshx.GenerateKey("kvn-cluster-x")
	if _, err := removeOtherClusterKeys(context.Background(), localShell{}, path, other, nil); err == nil {
		t.Fatal("ran without the current key authorized")
	}
	if got2, _ := os.ReadFile(path); !bytes.Equal(got, got2) {
		t.Fatal("file changed by a refused run")
	}
	// Undo a key installation.
	if err := unauthorizeKey(context.Background(), localShell{}, path, keep); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(mine)+"\n" {
		t.Fatalf("after unauthorize:\n%s", got)
	}
	if err := unauthorizeKey(context.Background(), localShell{}, path, mine); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); len(got) != 0 {
		t.Fatalf("after removing the last key:\n%s", got)
	}
}

func TestRerootCommand(t *testing.T) {
	for status, want := range map[int]string{2: "too old", 3: "not initialized", 127: "no kvn agent installed", 1: "something"} {
		f := &fakeRunner{answer: func(cmd, _ string) (string, error) {
			return "", &sshx.ExitError{Cmd: cmd, Status: status, Stderr: "kvn-agent: something\n"}
		}}
		_, err := Reroot(context.Background(), f, agent.RerootRequest{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("exit %d: %v", status, err)
		}
	}
	// The request goes on stdin, not into the command.
	f := &fakeRunner{answer: func(cmd, stdin string) (string, error) {
		return `{"old_cluster_id":"a","cluster_id":"b","node_id":"n","backup":"/x","records":3}`, nil
	}}
	res, err := Reroot(context.Background(), f, agent.RerootRequest{RootKey: []byte{1, 2}})
	if err != nil || res.ClusterID != "b" || res.Records != 3 {
		t.Fatalf("reroot: %+v %v", res, err)
	}
	if !strings.Contains(f.cmds[0], " reroot ") || strings.Contains(f.cmds[0], "root_key") || !strings.Contains(f.stdins[0], `"root_key":"AQI="`) {
		t.Fatalf("command %q stdin %q", f.cmds[0], f.stdins[0])
	}
}
