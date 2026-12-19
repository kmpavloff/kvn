package main

import (
	"encoding/json"
	"html"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kvn/internal/release"
)

const (
	testRepo   = "https://github.com/kmpavloff/kvn"
	testCommit = "0123456789abcdef0123456789abcdef01234567"
	testSigner = "1111111111111111111111111111111111111111111111111111111111111111"
)

// fakeRelease writes a release directory with small dummy files.
func fakeRelease(t *testing.T, root, v, date string, names []string, draft bool) string {
	t.Helper()
	dir := filepath.Join(root, v)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	signers := map[string]string{}
	for _, n := range names {
		name := "kvn-" + v + "-" + n
		if err := os.WriteFile(filepath.Join(dir, name), []byte("dummy "+name), 0o644); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(n, ".apk") {
			signers[name] = testSigner
		}
	}
	m, err := release.Build(dir, v, date, testCommit, draft, signers)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

var full = []string{
	"android-arm64.apk", "android-x86_64.apk",
	"cli-macos-arm64.tar.gz", "cli-macos-amd64.tar.gz", "cli-linux-amd64.tar.gz", "cli-linux-arm64.tar.gz",
	"cli-windows-amd64.zip",
}

func TestGenerate(t *testing.T) {
	tmp := t.TempDir()
	rels := filepath.Join(tmp, "release")
	old := fakeRelease(t, rels, "0.1.0", "2026-12-19", full[:3], false)
	cur := fakeRelease(t, rels, "0.10.0", "2027-03-01", full, false)
	mid := fakeRelease(t, rels, "0.9.1", "2027-02-01", full, false)
	out := filepath.Join(tmp, "site")
	o := Options{Out: out, Releases: []string{old, cur, mid}, RepoRoot: "..", RepoURL: testRepo}
	if err := Generate(o); err != nil {
		t.Fatal(err)
	}

	for _, f := range []string{
		"www/index.html", "www/en/index.html", "www/404.html", "www/releases.json",
		"Dockerfile", "nginx.conf", "security-headers.conf",
		"releases/0.10.0/release.json", "releases/0.10.0/SHA256SUMS", "releases/0.10.0/kvn-0.10.0-android-arm64.apk",
		"releases/0.1.0/kvn-0.1.0-cli-macos-arm64.tar.gz",
	} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
	// Every release directory is copied whole and still verifies.
	for _, v := range []string{"0.1.0", "0.9.1", "0.10.0"} {
		if _, err := release.Load(filepath.Join(out, "releases", v), true); err != nil {
			t.Errorf("copied release %s: %v", v, err)
		}
	}

	// releases.json: newest first, URLs resolve, files match the manifests.
	var idx Index
	b, err := os.ReadFile(filepath.Join(out, "www/releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&idx); err != nil {
		t.Fatal(err)
	}
	if idx.Schema != release.Schema || idx.Latest != "0.10.0" || len(idx.Releases) != 3 ||
		idx.Releases[0].Version != "0.10.0" || idx.Releases[1].Version != "0.9.1" || idx.Releases[2].Version != "0.1.0" {
		t.Fatalf("releases.json order: %+v", idx)
	}
	for _, r := range idx.Releases {
		m, err := release.Load(filepath.Join(out, "releases", r.Version), true)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Files) != len(m.Files) || r.Date != m.Date || r.Commit != m.Commit {
			t.Errorf("%s: index and manifest differ", r.Version)
		}
		for _, u := range []string{r.Manifest, r.Sums} {
			checkTarget(t, out, "www/releases.json", u)
		}
		for i, f := range r.Files {
			if f.File != m.Files[i] {
				t.Errorf("%s: %+v differs from the manifest %+v", r.Version, f.File, m.Files[i])
			}
			checkTarget(t, out, "www/releases.json", f.URL)
		}
	}

	ruPage := read(t, out, "www/index.html")
	enPage := read(t, out, "www/en/index.html")
	for name, page := range map[string]string{"www/index.html": ruPage, "www/en/index.html": enPage, "www/404.html": read(t, out, "www/404.html")} {
		checkLinks(t, out, name, page)
	}

	// The main button is the arm64 APK of the latest release; the card
	// states follow the files.
	if !strings.Contains(ruPage, `class="button" href="releases/0.10.0/kvn-0.10.0-android-arm64.apk" download`) {
		t.Error("ru: the main button is not the latest arm64 APK")
	}
	if !strings.Contains(enPage, `class="button" href="../releases/0.10.0/kvn-0.10.0-android-arm64.apk" download`) {
		t.Error("en: the main button is not the latest arm64 APK")
	}
	if i, j := strings.Index(ruPage, `class="button"`), strings.Index(ruPage, `id="downloads"`); i < 0 || i > j {
		t.Error("the main button is not before the list of downloads")
	}
	for id, avail := range map[string]bool{"android": true, "macos": false, "windows": false, "ios": false, "cli": true} {
		want := `class="card soon" id="card-` + id + `"`
		if avail {
			want = `class="card available" id="card-` + id + `"`
		}
		if !strings.Contains(ruPage, want) {
			t.Errorf("card %s: no %s", id, want)
		}
	}
	for _, s := range []string{"В работе", "Доступно", testSigner, "1 марта 2027", "0.9.1", "Предыдущие версии",
		"kvn-0.1.0-cli-macos-arm64.tar.gz", `lang="ru"`} {
		if !strings.Contains(ruPage, s) {
			t.Errorf("ru page has no %q", s)
		}
	}
	for _, s := range []string{"In progress", "1 March 2027", `lang="en"`, "Download for Android"} {
		if !strings.Contains(enPage, s) {
			t.Errorf("en page has no %q", s)
		}
	}
	// Card order without JavaScript: Android first.
	if a, c := strings.Index(ruPage, `id="card-android"`), strings.Index(ruPage, `id="card-cli"`); a < 0 || a > c {
		t.Error("Android is not the first card")
	}

	// Dockerfile: base, then one layer per release oldest first, page last.
	df := read(t, out, "Dockerfile")
	want := []string{"FROM " + DefaultBaseImage, "COPY releases/0.1.0/", "COPY releases/0.9.1/", "COPY releases/0.10.0/", "COPY www/ /srv/www/"}
	pos := -1
	for _, w := range want {
		i := strings.Index(df, w)
		if i <= pos {
			t.Errorf("Dockerfile: %q missing or out of order:\n%s", w, df)
		}
		pos = i
	}

	// Assets: no imports or URLs to other sites.
	ents, _ := os.ReadDir(filepath.Join(out, "www/assets"))
	if len(ents) != 4 {
		t.Errorf("assets: %d files", len(ents))
	}
	for _, e := range ents {
		s := read(t, out, "www/assets/"+e.Name())
		if strings.HasSuffix(e.Name(), ".png") {
			continue
		}
		if regexp.MustCompile(`(?i)https?:|@import|//[a-z]`).MatchString(strings.ReplaceAll(s, "http://www.w3.org/2000/svg", "")) {
			t.Errorf("asset %s refers to another site", e.Name())
		}
	}

	// A second run replaces the output.
	if err := Generate(o); err != nil {
		t.Errorf("second run: %v", err)
	}
}

func read(t *testing.T, out, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	attrRE = regexp.MustCompile(`\s(?:href|src)="([^"]*)"`)
	idRE   = regexp.MustCompile(`\sid="([^"]*)"`)
	urlRE  = regexp.MustCompile(`(?i)\b(?:https?:)?//[^\s"'<>)]+`)
)

// checkLinks: every link of a page resolves to a generated file (or an
// element of the page), and the only URL to another site is the repository.
func checkLinks(t *testing.T, out, page, body string) {
	t.Helper()
	ids := map[string]bool{}
	for _, m := range idRE.FindAllStringSubmatch(body, -1) {
		ids[m[1]] = true
	}
	for _, m := range attrRE.FindAllStringSubmatch(body, -1) {
		u := html.UnescapeString(m[1])
		switch {
		case u == testRepo:
			continue
		case strings.HasPrefix(u, "#"):
			if !ids[u[1:]] {
				t.Errorf("%s: link %s has no target", page, u)
			}
			continue
		}
		checkTarget(t, out, page, u)
	}
	for _, u := range urlRE.FindAllString(body, -1) {
		if u != testRepo && u != "http://www.w3.org/2000/svg" {
			t.Errorf("%s: external URL %s", page, u)
		}
	}
	if strings.Contains(body, " style=") || strings.Contains(body, "<style") || regexp.MustCompile(`<script>`).MatchString(body) {
		t.Errorf("%s: inline style or script (blocked by the CSP)", page)
	}
}

// checkTarget resolves a relative or root-absolute URL of the page (as
// served: www/ at the root, releases/ under /releases/) to a file.
func checkTarget(t *testing.T, out, page, raw string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		t.Errorf("%s: bad link %q", page, raw)
		return
	}
	served := "/" + strings.TrimPrefix(path.Dir(strings.TrimPrefix(page, "www/")), ".") + "/"
	p := u.Path
	if !strings.HasPrefix(p, "/") {
		p = path.Join(served, p)
		if strings.HasSuffix(u.Path, "/") || u.Path == "" {
			p += "/"
		}
	}
	file := filepath.Join(out, "www", filepath.FromSlash(p))
	if rest, ok := strings.CutPrefix(p, "/releases/"); ok {
		file = filepath.Join(out, "releases", filepath.FromSlash(rest))
	}
	if strings.HasSuffix(p, "/") {
		file = filepath.Join(file, "index.html")
	}
	if st, err := os.Stat(file); err != nil || st.IsDir() {
		t.Errorf("%s: link %q does not resolve (%s)", page, raw, file)
	}
}

func TestGenerateRefuses(t *testing.T) {
	tmp := t.TempDir()
	rels := filepath.Join(tmp, "release")
	draft := fakeRelease(t, rels, "0.2.0", "2027-01-01", full[2:], true)
	out := filepath.Join(tmp, "site")
	o := Options{Out: out, Releases: []string{draft}, RepoRoot: "..", RepoURL: testRepo}
	if err := Generate(o); err == nil || !strings.Contains(err.Error(), "draft") {
		t.Errorf("draft release: %v", err)
	}
	// Allowed for checks: no Android file, so the Android card is "in
	// progress" and there is no main button.
	o.AllowDraft = true
	if err := Generate(o); err != nil {
		t.Fatal(err)
	}
	page := read(t, out, "www/index.html")
	if strings.Contains(page, `class="button"`) || !strings.Contains(page, `class="card soon" id="card-android"`) {
		t.Error("without an APK: main button shown or Android not in progress")
	}
	checkLinks(t, out, "www/index.html", page)

	// A file that differs from its manifest.
	good := fakeRelease(t, rels, "0.3.0", "2027-01-02", full, false)
	os.WriteFile(filepath.Join(good, "kvn-0.3.0-android-arm64.apk"), []byte("tampered"), 0o644)
	if err := Generate(Options{Out: out, Releases: []string{good}, RepoRoot: "..", RepoURL: testRepo}); err == nil {
		t.Error("tampered file: no error")
	}

	// The same version twice; an output directory made by someone else.
	ok := fakeRelease(t, filepath.Join(tmp, "other"), "0.4.0", "2027-01-03", full, false)
	if err := Generate(Options{Out: out, Releases: []string{ok, ok}, RepoRoot: "..", RepoURL: testRepo}); err == nil {
		t.Error("duplicate version: no error")
	}
	foreign := filepath.Join(tmp, "foreign")
	os.MkdirAll(foreign, 0o755)
	os.WriteFile(filepath.Join(foreign, "keep"), []byte("x"), 0o644)
	if err := Generate(Options{Out: foreign, Releases: []string{ok}, RepoRoot: "..", RepoURL: testRepo}); err == nil {
		t.Error("foreign output directory: no error")
	}
	if _, err := os.Stat(filepath.Join(foreign, "keep")); err != nil {
		t.Error("foreign output directory was touched")
	}
	if err := Generate(Options{Out: out, RepoRoot: "..", RepoURL: testRepo}); err == nil {
		t.Error("no releases: no error")
	}
}

func TestAppIcon(t *testing.T) {
	b, err := appIcon("..")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.HasPrefix(s, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108">`) || !strings.Contains(s, "<path ") {
		t.Errorf("icon: %s", s)
	}
}

func TestTexts(t *testing.T) {
	// Both languages describe every card and every file label.
	for _, tx := range []*text{&ru, &en} {
		for _, c := range cards {
			ct, ok := tx.Cards[c.ID]
			if !ok || ct.Title == "" || ct.Soon == "" {
				t.Errorf("%s: card %s has no title or in-progress text", tx.Lang, c.ID)
			}
		}
		if !slices.Equal(keys(ru.Labels), keys(en.Labels)) {
			t.Errorf("labels differ between languages")
		}
	}
	if got := ru.size(63_530_377); got != "63,5 МБ" {
		t.Errorf("ru size: %q", got)
	}
	if got := en.size(12_345); got != "0.01 MB" {
		t.Errorf("en size: %q", got)
	}
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	slices.Sort(k)
	return k
}
