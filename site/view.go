package main

import (
	"slices"

	"kvn/internal/release"
)

// page is the data of page.html.tmpl.
type page struct {
	T         *text
	Root      string // prefix to the site root: "", "../" or "/"
	OtherURL  string
	OtherLang string
	RepoURL   string
	Assets    map[string]string
	Latest    releaseView
	Primary   *fileView // the main button: Android arm64 of the latest release
	Cards     []cardView
	Older     []releaseView
	Signer    string // the APK signing certificate of the latest release
}

type releaseView struct {
	Version  string
	Date     string // formatted
	ISODate  string
	Sums     string // URL relative to the root
	Manifest string
	Files    []fileView
}

type fileView struct {
	Label  string
	Name   string
	URL    string // relative to the root
	Size   string
	SHA256 string
	OS     string // for highlighting the visitor's system (CLI)
}

type cardView struct {
	ID        string
	Text      cardText
	Available bool
	Files     []fileView
}

func viewFile(t *text, m *release.Manifest, f release.File) fileView {
	return fileView{
		Label:  t.label(f.Kind, f.Platform, f.Arch),
		Name:   f.Name,
		URL:    "releases/" + m.Version + "/" + f.Name,
		Size:   t.size(f.Size),
		SHA256: f.SHA256,
		OS:     f.Platform,
	}
}

// archOrder puts the common choice first (arm64 phones, Apple Silicon).
var archOrder = []string{"arm64", "universal", "amd64", "x86_64"}

// platformOrder orders the CLI files.
var platformOrder = []string{"macos", "linux", "windows", "android", "ios"}

func sortFiles(fs []release.File) {
	slices.SortStableFunc(fs, func(a, b release.File) int {
		if d := slices.Index(platformOrder, a.Platform) - slices.Index(platformOrder, b.Platform); d != 0 {
			return d
		}
		return slices.Index(archOrder, a.Arch) - slices.Index(archOrder, b.Arch)
	})
}

func viewRelease(t *text, m *release.Manifest) releaseView {
	base := "releases/" + m.Version + "/"
	r := releaseView{Version: m.Version, Date: t.date(m.Date), ISODate: m.Date, Sums: base + release.SumsName,
		Manifest: base + release.ManifestName}
	fs := slices.Clone(m.Files)
	slices.SortStableFunc(fs, func(a, b release.File) int {
		return slices.IndexFunc(cards, func(c card) bool { return c.matches(a) }) -
			slices.IndexFunc(cards, func(c card) bool { return c.matches(b) })
	})
	for _, f := range fs {
		r.Files = append(r.Files, viewFile(t, m, f))
	}
	return r
}

func (c card) matches(f release.File) bool {
	return f.Kind == c.Kind && (c.Platform == "" || c.Platform == f.Platform)
}

// pageData builds the page of one language; rels are newest first.
func pageData(t *text, rels []*release.Manifest, repoURL, root string, assets map[string]string) *page {
	latest := rels[0]
	p := &page{T: t, Root: root, RepoURL: repoURL, Assets: assets, Latest: viewRelease(t, latest)}
	for _, c := range cards {
		cv := cardView{ID: c.ID, Text: t.Cards[c.ID]}
		var fs []release.File
		for _, f := range latest.Files {
			if c.matches(f) {
				fs = append(fs, f)
			}
		}
		sortFiles(fs)
		for _, f := range fs {
			cv.Files = append(cv.Files, viewFile(t, latest, f))
			if f.SignerSHA256 != "" && f.Platform == "android" {
				p.Signer = f.SignerSHA256
			}
		}
		cv.Available = len(cv.Files) > 0
		if c.ID == "android" && cv.Available {
			p.Primary = &cv.Files[0]
		}
		p.Cards = append(p.Cards, cv)
	}
	for _, m := range rels[1:] {
		p.Older = append(p.Older, viewRelease(t, m))
	}
	return p
}
