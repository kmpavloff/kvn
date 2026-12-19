// Command site generates the download site (kvn.4qube.ru, site/README.md)
// from release directories made by tool/release.sh:
//
//	go run ./site [-out build/site] [-allow-draft] build/release/0.1.0 [build/release/0.2.0 ...]
//
// The output is the build context of the site image:
//
//	OUT/www/        the page (index.html, en/index.html), releases.json, assets/, 404.html
//	OUT/releases/   one directory per version: its files, SHA256SUMS, release.json
//	OUT/Dockerfile  nginx serving www/ and releases/ as /srv/www (one layer per version)
//	OUT/nginx.conf, OUT/security-headers.conf
//
// Nothing on the page loads from another site; the only external link is
// the source repository.
package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	ttemplate "text/template"

	"kvn/internal/release"
)

//go:embed templates static image
var embedded embed.FS

// DefaultBaseImage is the image the site image is built from: nginx
// running as an unprivileged user (uid 101) on port 8080.
const DefaultBaseImage = "nginxinc/nginx-unprivileged:1.29-alpine"

// marker marks a directory written by this generator, which it may
// replace.
const marker = ".kvn-site"

// Options configure Generate.
type Options struct {
	// Out is the output directory; it is replaced if a previous run made
	// it, and must not exist (or be empty) otherwise.
	Out string
	// Releases are release directories (build/release/<version>).
	Releases []string
	// RepoRoot is the repository root (the app icon is read from it).
	RepoRoot string
	// RepoURL is the source repository, the page's only external link.
	RepoURL string
	// BaseImage is the FROM of the generated Dockerfile.
	BaseImage string
	// AllowDraft accepts releases marked draft (for checks only).
	AllowDraft bool
}

func main() {
	var o Options
	flag.StringVar(&o.Out, "out", "build/site", "output directory")
	flag.StringVar(&o.RepoRoot, "root", ".", "repository root")
	flag.StringVar(&o.RepoURL, "repo-url", "https://github.com/kmpavloff/kvn", "source repository URL")
	flag.StringVar(&o.BaseImage, "base-image", DefaultBaseImage, "base image of the generated Dockerfile")
	flag.BoolVar(&o.AllowDraft, "allow-draft", false, "accept draft releases (never for publishing)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: go run ./site [flags] RELEASE_DIR...")
		flag.PrintDefaults()
	}
	flag.Parse()
	o.Releases = flag.Args()
	if err := Generate(o); err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
	fmt.Println("site: wrote", o.Out)
}

// Index is releases.json: every published version, newest first. URLs are
// relative to releases.json.
type Index struct {
	Schema   int            `json:"schema"`
	Latest   string         `json:"latest"`
	Releases []IndexRelease `json:"releases"`
}

// IndexRelease is one version in releases.json.
type IndexRelease struct {
	Version  string      `json:"version"`
	Date     string      `json:"date"`
	Commit   string      `json:"commit"`
	Manifest string      `json:"manifest"`
	Sums     string      `json:"sums"`
	Files    []IndexFile `json:"files"`
}

// IndexFile is a release file with its URL.
type IndexFile struct {
	release.File
	URL string `json:"url"`
}

// Generate writes the site.
func Generate(o Options) error {
	if len(o.Releases) == 0 {
		return errors.New("no release directories given")
	}
	if o.BaseImage == "" {
		o.BaseImage = DefaultBaseImage
	}
	if !strings.HasPrefix(o.RepoURL, "https://") {
		return fmt.Errorf("repository URL %q is not https", o.RepoURL)
	}
	var rels []*release.Manifest
	dirs := map[string]string{}
	for _, d := range o.Releases {
		m, err := release.Load(d, true)
		if err != nil {
			return err
		}
		if m.Draft && !o.AllowDraft {
			return fmt.Errorf("%s is a draft release (made with --skip-android or --allow-dirty); not publishing it", d)
		}
		if _, dup := dirs[m.Version]; dup {
			return fmt.Errorf("version %s given twice", m.Version)
		}
		dirs[m.Version] = d
		rels = append(rels, m)
	}
	slices.SortFunc(rels, func(a, b *release.Manifest) int {
		switch {
		case release.Newer(a.Version, b.Version):
			return -1
		case release.Newer(b.Version, a.Version):
			return 1
		}
		return 0
	})
	if err := prepareOut(o.Out); err != nil {
		return err
	}
	www := filepath.Join(o.Out, "www")
	if err := os.MkdirAll(filepath.Join(www, "assets"), 0o755); err != nil {
		return err
	}

	// Release files, unchanged.
	for _, m := range rels {
		dst := filepath.Join(o.Out, "releases", m.Version)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		names := []string{release.ManifestName, release.SumsName}
		for _, f := range m.Files {
			names = append(names, f.Name)
		}
		for _, n := range names {
			if err := linkOrCopy(filepath.Join(dirs[m.Version], n), filepath.Join(dst, n)); err != nil {
				return err
			}
		}
	}

	// Assets with content-hashed names (cached for a year).
	assets := map[string]string{}
	for _, a := range []string{"style.css", "platform.js"} {
		b, err := embedded.ReadFile("static/" + a)
		if err != nil {
			return err
		}
		if assets[a], err = writeAsset(www, a, b); err != nil {
			return err
		}
	}
	icon, err := appIcon(o.RepoRoot)
	if err != nil {
		return err
	}
	if assets["icon.svg"], err = writeAsset(www, "icon.svg", icon); err != nil {
		return err
	}
	touch, err := os.ReadFile(filepath.Join(o.RepoRoot, "app/android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png"))
	if err != nil {
		return fmt.Errorf("app icon: %w", err)
	}
	if assets["touch-icon.png"], err = writeAsset(www, "touch-icon.png", touch); err != nil {
		return err
	}

	// releases.json.
	idx := Index{Schema: release.Schema, Latest: rels[0].Version, Releases: []IndexRelease{}}
	for _, m := range rels {
		base := "releases/" + m.Version + "/"
		r := IndexRelease{Version: m.Version, Date: m.Date, Commit: m.Commit, Manifest: base + release.ManifestName,
			Sums: base + release.SumsName}
		for _, f := range m.Files {
			r.Files = append(r.Files, IndexFile{File: f, URL: base + f.Name})
		}
		idx.Releases = append(idx.Releases, r)
	}
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(www, "releases.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}

	// Pages.
	tmpl, err := template.New("").Funcs(template.FuncMap{"inc": func(i int) int { return i + 1 }}).
		ParseFS(embedded, "templates/*.tmpl")
	if err != nil {
		return err
	}
	for _, p := range []struct {
		t     *text
		dir   string
		root  string
		other string
		olang string
	}{
		{&ru, "", "", "en/", "en"},
		{&en, "en", "../", "../", "ru"},
	} {
		d := pageData(p.t, rels, o.RepoURL, p.root, assets)
		d.OtherURL, d.OtherLang = p.other, p.olang
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "page.html.tmpl", d); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(www, p.dir), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(www, p.dir, "index.html"), buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	// The 404 page is served for any path, so its links are absolute.
	var buf bytes.Buffer
	nf := pageData(&ru, rels, o.RepoURL, "/", assets)
	if err := tmpl.ExecuteTemplate(&buf, "404.html.tmpl", map[string]any{"Ru": nf, "En": pageData(&en, rels, o.RepoURL, "/", assets)}); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(www, "404.html"), buf.Bytes(), 0o644); err != nil {
		return err
	}

	// Image build context.
	for _, f := range []string{"nginx.conf", "security-headers.conf"} {
		b, err := embedded.ReadFile("image/" + f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(o.Out, f), b, 0o644); err != nil {
			return err
		}
	}
	var versions []string
	for i := len(rels) - 1; i >= 0; i-- { // oldest first: earlier layers stay shared
		versions = append(versions, rels[i].Version)
	}
	df, err := ttemplate.New("Dockerfile.tmpl").ParseFS(embedded, "image/Dockerfile.tmpl")
	if err != nil {
		return err
	}
	buf.Reset()
	if err := df.Execute(&buf, map[string]any{"BaseImage": o.BaseImage, "Versions": versions}); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.Out, "Dockerfile"), buf.Bytes(), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(o.Out, marker), []byte("generated by go run ./site\n"), 0o644)
}

func prepareOut(out string) error {
	if out == "" || filepath.Clean(out) == "." || filepath.Clean(out) == "/" {
		return fmt.Errorf("bad output directory %q", out)
	}
	ents, err := os.ReadDir(out)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case len(ents) == 0:
	default:
		if _, err := os.Stat(filepath.Join(out, marker)); err != nil {
			return fmt.Errorf("%s exists and was not made by this generator; not replacing it", out)
		}
		if err := os.RemoveAll(out); err != nil {
			return err
		}
	}
	return os.MkdirAll(out, 0o755)
}

// linkOrCopy hard-links src to dst (the release files are large and never
// change) or copies it, keeping its modification time.
func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chtimes(dst, st.ModTime(), st.ModTime())
}

// writeAsset writes www/assets/<name with a content hash> and returns its
// path relative to www.
func writeAsset(www, name string, b []byte) (string, error) {
	sum := sha256.Sum256(b)
	ext := path.Ext(name)
	hashed := strings.TrimSuffix(name, ext) + "." + hex.EncodeToString(sum[:])[:10] + ext
	rel := "assets/" + hashed
	return rel, os.WriteFile(filepath.Join(www, filepath.FromSlash(rel)), b, 0o644)
}

var pathRE = regexp.MustCompile(`<path\b[^>]*/>`)

// appIcon draws the app icon (app/assets/icon/<DESIGN>.svg: the glyph on
// the 108x108 adaptive icon canvas) on the app's primary colour, as the
// Android launcher icon (app/tool/icon/make_icons.swift).
func appIcon(root string) ([]byte, error) {
	design, err := os.ReadFile(filepath.Join(root, "app/assets/icon/DESIGN"))
	if err != nil {
		return nil, fmt.Errorf("app icon: %w", err)
	}
	name := strings.TrimSpace(string(design))
	if name == "" || strings.ContainsAny(name, `/\.`) {
		return nil, fmt.Errorf("app icon: bad design %q", name)
	}
	svg, err := os.ReadFile(filepath.Join(root, "app/assets/icon", name+".svg"))
	if err != nil {
		return nil, fmt.Errorf("app icon: %w", err)
	}
	if !bytes.Contains(svg, []byte(`viewBox="0 0 108 108"`)) {
		return nil, errors.New("app icon: the glyph is not on the 108x108 canvas")
	}
	paths := pathRE.FindAll(svg, -1)
	if len(paths) == 0 {
		return nil, errors.New("app icon: no <path> in the glyph")
	}
	g := `<g fill="#FFFFFF">`
	if bytes.Contains(svg, []byte("stroke-width")) { // stroked paths set fill="none" themselves
		g = `<g fill="#FFFFFF" stroke="#FFFFFF">`
	}
	var b bytes.Buffer
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108">` +
		`<rect width="108" height="108" rx="24" fill="#2D5DA1"/>` + g)
	for _, p := range paths {
		b.Write(p)
	}
	b.WriteString("</g></svg>\n")
	return b.Bytes(), nil
}
