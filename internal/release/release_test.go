package release

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersionCode(t *testing.T) {
	for _, c := range []struct {
		v    string
		want int
		ok   bool
	}{
		{"0.1.0", 1000, true},
		{"0.1.1", 1001, true},
		{"1.0.0", 1_000_000, true},
		{"1.999.999", 1_999_999, true},
		{"1999.0.0", 1_999_000_000, true},
		{"2000.0.0", 0, false},
		{"0.1000.0", 0, false},
		{"0.1.0-rc.1", 0, false},
		{"v0.1.0", 0, false},
		{"01.1.0", 0, false},
		{"0.1", 0, false},
	} {
		got, err := VersionCode(c.v)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("VersionCode(%q) = %d, %v; want %d, ok %v", c.v, got, err, c.want, c.ok)
		}
	}
	// Grows with the version.
	prev := -1
	for _, v := range []string{"0.1.0", "0.1.9", "0.2.0", "0.10.0", "1.0.0", "1.0.1", "2.0.0"} {
		n, _ := VersionCode(v)
		if n <= prev {
			t.Errorf("VersionCode(%s) = %d, not above %d", v, n, prev)
		}
		prev = n
	}
}

func TestParseName(t *testing.T) {
	for _, c := range []struct {
		name, platform, arch, kind string
	}{
		{"kvn-1.2.3-android-arm64.apk", "android", "arm64", KindApp},
		{"kvn-1.2.3-android-x86_64.apk", "android", "x86_64", KindApp},
		{"kvn-1.2.3-cli-macos-arm64.tar.gz", "macos", "arm64", KindCLI},
		{"kvn-1.2.3-cli-windows-amd64.zip", "windows", "amd64", KindCLI},
		{"kvn-1.2.3-macos-universal.dmg", "macos", "universal", KindApp},
	} {
		p, a, k, err := ParseName("1.2.3", c.name)
		if err != nil || p != c.platform || a != c.arch || k != c.kind {
			t.Errorf("ParseName(%s) = %s %s %s %v", c.name, p, a, k, err)
		}
	}
	for _, name := range []string{
		"kvn-1.2.4-android-arm64.apk", "kvn-1.2.3-android-arm64.txt", "kvn-1.2.3-android.apk",
		"kvn-1.2.3-plan9-arm64.zip", "kvn-1.2.3-android-mips.apk", "kvn-1.2.3-cli-linux.tar.gz", "README",
	} {
		if _, _, _, err := ParseName("1.2.3", name); err == nil {
			t.Errorf("ParseName(%s): no error", name)
		}
	}
}

const commit = "0123456789abcdef0123456789abcdef01234567"

func TestBuildWriteLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "1.2.3")
	os.Mkdir(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "kvn-1.2.3-android-arm64.apk"), []byte("apk"), 0o644)
	os.WriteFile(filepath.Join(dir, "kvn-1.2.3-cli-linux-amd64.tar.gz"), []byte("cli"), 0o644)
	signer := strings.Repeat("ab", 32)
	m, err := Build(dir, "1.2.3", "2026-12-19", commit, false, map[string]string{"kvn-1.2.3-android-arm64.apk": signer})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || m.Files[0].Name != "kvn-1.2.3-android-arm64.apk" || m.Files[0].SignerSHA256 != signer ||
		m.Files[1].Kind != KindCLI || m.Files[1].Size != 3 {
		t.Fatalf("manifest: %+v", m)
	}
	if err := m.Write(dir); err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, SumsName))
	if !strings.Contains(string(sums), "  kvn-1.2.3-cli-linux-amd64.tar.gz\n") || strings.Count(string(sums), "\n") != 2 {
		t.Errorf("SHA256SUMS:\n%s", sums)
	}
	got, err := Load(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "1.2.3" || len(got.Files) != 2 {
		t.Errorf("loaded %+v", got)
	}

	// A changed file, an extra file, a wrong directory name.
	os.WriteFile(filepath.Join(dir, "kvn-1.2.3-android-arm64.apk"), []byte("APK"), 0o644)
	if _, err := Load(dir, true); err == nil {
		t.Error("changed file: no error")
	}
	if _, err := Load(dir, false); err != nil {
		t.Errorf("without verify: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "kvn-1.2.3-android-arm64.apk"), []byte("apk"), 0o644)
	os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o644)
	if _, err := Load(dir, true); err == nil {
		t.Error("extra file: no error")
	}
	os.Remove(filepath.Join(dir, "extra"))
	other := filepath.Join(filepath.Dir(dir), "1.2.4")
	os.Rename(dir, other)
	if _, err := Load(other, false); err == nil {
		t.Error("directory name differs from the version: no error")
	}

	// Bad inputs to Build.
	os.Rename(other, dir)
	if _, err := Build(dir, "1.2.3", "19.12.2026", commit, false, nil); err == nil {
		t.Error("bad date: no error")
	}
	if _, err := Build(dir, "1.2.3", "2026-12-19", "abc", false, nil); err == nil {
		t.Error("short commit: no error")
	}
	if _, err := Build(dir, "1.2.3", "2026-12-19", commit, false, map[string]string{"nope.apk": signer}); err == nil {
		t.Error("signer for a missing file: no error")
	}
}

func TestPackDeterministic(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "kvn")
	txt := filepath.Join(tmp, "README.txt")
	os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o700)
	os.WriteFile(txt, []byte("hello\n"), 0o600)
	files := []PackFile{{Src: bin, Name: "kvn", Exec: true}, {Src: txt, Name: "README.txt"}}
	mtime := time.Unix(1_800_000_000, 0)
	for _, ext := range []string{".tar.gz", ".zip"} {
		a, b := filepath.Join(tmp, "a"+ext), filepath.Join(tmp, "b"+ext)
		if err := Pack(a, "kvn-1.2.3", files, mtime); err != nil {
			t.Fatal(err)
		}
		// Different source times and modes must not matter.
		os.Chtimes(bin, time.Now(), time.Now())
		os.Chmod(txt, 0o644)
		if err := Pack(b, "kvn-1.2.3", files, mtime); err != nil {
			t.Fatal(err)
		}
		x, _ := os.ReadFile(a)
		y, _ := os.ReadFile(b)
		if !bytes.Equal(x, y) {
			t.Errorf("%s: archives differ", ext)
		}
		entries := listArchive(t, a)
		want := "kvn-1.2.3/ 755|kvn-1.2.3/kvn 755|kvn-1.2.3/README.txt 644"
		if strings.Join(entries, "|") != want {
			t.Errorf("%s: entries %v, want %s", ext, entries, want)
		}
	}
	if err := Pack(filepath.Join(tmp, "c.tar.gz"), "kvn", []PackFile{{Src: bin, Name: "../kvn"}}, mtime); err == nil {
		t.Error("entry outside the directory: no error")
	}
	if _, err := os.Stat(filepath.Join(tmp, "c.tar.gz")); err == nil {
		t.Error("failed archive left behind")
	}
}

func listArchive(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	if strings.HasSuffix(path, ".zip") {
		r, err := zip.OpenReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for _, f := range r.File {
			out = append(out, f.Name+" "+modeString(f.Mode().Perm()))
		}
		return out
	}
	f, _ := os.Open(path)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if gz.Name != "" || !gz.ModTime.IsZero() {
		t.Errorf("gzip header has name %q, time %v", gz.Name, gz.ModTime)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.ModTime.Unix() != 1_800_000_000 {
			t.Errorf("%s: owner %d:%d %q:%q time %v", h.Name, h.Uid, h.Gid, h.Uname, h.Gname, h.ModTime)
		}
		out = append(out, h.Name+" "+modeString(os.FileMode(h.Mode).Perm()))
	}
	return out
}

func modeString(m os.FileMode) string { return fmt.Sprintf("%o", m) }
