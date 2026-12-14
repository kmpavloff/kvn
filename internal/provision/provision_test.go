package provision

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"kvn/internal/version"
)

func TestSupportedOS(t *testing.T) {
	for _, c := range []struct {
		id, ver string
		ok      bool
	}{
		{"debian", "12", true}, {"debian", "13", true}, {"debian", "11", false},
		{"ubuntu", "22.04", true}, {"ubuntu", "24.04", true}, {"ubuntu", "20.04", false},
		{"ubuntu", "22.10", true}, {"centos", "9", false},
	} {
		if err := supportedOS(c.id, c.ver); (err == nil) != c.ok {
			t.Errorf("%s %s: %v", c.id, c.ver, err)
		}
	}
	if goarch("x86_64") != "amd64" || goarch("aarch64") != "arm64" || goarch("armv7l") != "" {
		t.Error("goarch")
	}
}

func TestRenderedFiles(t *testing.T) {
	fw := firewallText([]string{"22", "2222"}, 443)
	for _, want := range []string{"policy drop", "tcp dport { 22, 2222, 443 } accept", "ct state established,related accept", "delete table inet kvn"} {
		if !strings.Contains(fw, want) {
			t.Errorf("firewall lacks %q", want)
		}
	}
	if !strings.Contains(fail2banText([]string{"22"}), "port = 22") {
		t.Error("fail2ban port")
	}
	if !strings.Contains(sshdHardening, "PasswordAuthentication no") {
		t.Error("sshd hardening")
	}
}

// fakeNode simulates the node side of installXray: the installed xray
// binary and the upload command.
type fakeNode struct {
	installed []byte
	cmds      []string
}

func (n *fakeNode) Run(_ context.Context, cmd string, stdin io.Reader) (string, error) {
	n.cmds = append(n.cmds, cmd)
	switch {
	case cmd == "sha256sum "+xrayBin+" 2>/dev/null":
		if n.installed == nil {
			return "", exitErr(cmd, "No such file")
		}
		return sha(n.installed) + "  " + xrayBin + "\n", nil
	case strings.Contains(cmd, "gzip -dc > "+xrayBin+".new"):
		zr, err := gzip.NewReader(stdin)
		if err != nil {
			return "", exitErr(cmd, "gzip: "+err.Error())
		}
		b, err := io.ReadAll(zr)
		if err != nil {
			return "", exitErr(cmd, "gzip: "+err.Error())
		}
		// The script compares with the digest in its text.
		if !strings.Contains(cmd, `if [ "$sum" != `+sha(b)+" ]") {
			return "", exitErr(cmd, "uploaded xray has SHA-256 "+sha(b))
		}
		n.installed = b
		return "Xray 26.11.9 (Xray, Penetrates Everything.)\n", nil
	}
	return "", exitErr(cmd, "unexpected command")
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestInstallXray(t *testing.T) {
	bin := bytes.Repeat([]byte("pinned xray "), 50000)
	asset := version.XrayAsset{Name: "Xray-test.zip", BinarySHA256: sha(bin)}
	calls := 0
	get := func(_ context.Context, arch string, progress func(string)) ([]byte, error) {
		calls++
		if arch != "arm64" {
			t.Errorf("arch = %q", arch)
		}
		progress("downloading")
		return bin, nil
	}
	var msgs []string
	progress := func(m string) { msgs = append(msgs, m) }
	node := &fakeNode{installed: []byte("old xray")}

	msg, changed, err := installXray(context.Background(), node, "arm64", asset, get, progress)
	if err != nil || !changed || calls != 1 {
		t.Fatalf("install: %q %v %v calls=%d", msg, changed, err, calls)
	}
	if !bytes.Equal(node.installed, bin) {
		t.Fatal("node has a different binary")
	}
	if !strings.Contains(msg, "sha256 verified on the node") || !strings.Contains(strings.Join(msgs, "\n"), "uploading xray") {
		t.Fatalf("msg %q, progress %q", msg, msgs)
	}
	for _, c := range node.cmds {
		if strings.Contains(c, "curl") || strings.Contains(c, "github") || strings.Contains(c, "unzip") {
			t.Fatalf("node told to download: %q", c)
		}
	}

	// Idempotent: the exact binary is installed, nothing is fetched or uploaded.
	node.cmds = nil
	_, changed, err = installXray(context.Background(), node, "arm64", asset, get, progress)
	if !errors.Is(err, errSkip) || changed || calls != 1 || len(node.cmds) != 1 {
		t.Fatalf("re-run: changed=%v err=%v calls=%d cmds=%q", changed, err, calls, node.cmds)
	}
}

func TestInstallXrayRejectsWrongBinary(t *testing.T) {
	asset := version.XrayAsset{Name: "Xray-test.zip", BinarySHA256: sha([]byte("pinned"))}
	node := &fakeNode{}
	get := func(context.Context, string, func(string)) ([]byte, error) { return []byte("tampered"), nil }
	_, changed, err := installXray(context.Background(), node, "amd64", asset, get, func(string) {})
	if err == nil || changed || !strings.Contains(err.Error(), "not uploaded") {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if len(node.cmds) != 1 || node.installed != nil {
		t.Fatalf("something was uploaded: %q", node.cmds)
	}
	// An error obtaining the archive is reported as such.
	get = func(context.Context, string, func(string)) ([]byte, error) { return nil, errors.New("offline") }
	if _, _, err := installXray(context.Background(), node, "amd64", asset, get, func(string) {}); err == nil ||
		!strings.Contains(err.Error(), "on this machine: offline") {
		t.Fatalf("err = %v", err)
	}
}

func TestPackagesNeedNoDownloadTools(t *testing.T) {
	for _, p := range Packages {
		if p == "curl" || p == "wget" || p == "unzip" {
			t.Errorf("node package list contains %s; xray is delivered from the admin machine", p)
		}
	}
}
