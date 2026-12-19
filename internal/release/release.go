// Package release describes a kvn release directory: the files published
// for one version, their manifest (release.json) and checksums
// (SHA256SUMS). tool/release.sh fills the directory (through
// tool/release), the site generator (site/) reads it. The schema is
// documented in site/README.md.
package release

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"kvn/internal/version"
)

// Schema is the version of the release.json and releases.json formats.
const Schema = 1

// File names of the manifest and checksums in a release directory.
const (
	ManifestName = "release.json"
	SumsName     = "SHA256SUMS"
)

// Kinds of published files.
const (
	KindApp = "app" // the kvn app (admin and client)
	KindCLI = "cli" // the admin CLI with the node agents
)

// Platforms a file can be for.
var Platforms = []string{"android", "macos", "windows", "ios", "linux"}

// Archs a file can be for: Go names for the CLI, ABI names for Android,
// universal for a fat macOS app.
var Archs = []string{"arm64", "amd64", "x86_64", "universal"}

// Exts are the file extensions a published file may have.
var Exts = []string{".apk", ".tar.gz", ".zip", ".dmg", ".msi", ".exe"}

// File is one published file of a release.
type File struct {
	// Name is the file name in the release directory and in its URL.
	Name string `json:"name"`
	// Platform is one of Platforms.
	Platform string `json:"platform"`
	// Arch is one of Archs.
	Arch string `json:"arch"`
	// Kind is KindApp or KindCLI.
	Kind string `json:"kind"`
	// Size is the file size in bytes.
	Size int64 `json:"size"`
	// SHA256 is the lowercase hex digest of the file.
	SHA256 string `json:"sha256"`
	// SignerSHA256 is the SHA-256 digest of the signing certificate
	// (Android APKs: "apksigner verify --print-certs"), lowercase hex.
	SignerSHA256 string `json:"signer_sha256,omitempty"`
}

// Manifest is release.json.
type Manifest struct {
	Schema int `json:"schema"`
	// Version is MAJOR.MINOR.PATCH.
	Version string `json:"version"`
	// Date is the release date, YYYY-MM-DD (UTC).
	Date string `json:"date"`
	// Commit is the git commit the release was built from.
	Commit string `json:"commit"`
	// Draft marks a directory made for checking the release script
	// (a dirty tree or a partial build); the site refuses it by default.
	Draft bool   `json:"draft,omitempty"`
	Files []File `json:"files"`
}

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)

// ValidVersion reports whether v is a release version: MAJOR.MINOR.PATCH
// without a pre-release or build suffix, MINOR and PATCH below 1000 and
// MAJOR below 2000 (so VersionCode fits Android's limit).
func ValidVersion(v string) bool {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	return major < 2000
}

// VersionCode is the Android versionCode (Flutter's --build-number) of a
// release version: MAJOR*1000000 + MINOR*1000 + PATCH. It grows with the
// version. Flutter adds ABI*1000 to it for --split-per-abi APKs (arm64-v8a
// 2, x86_64 4), which keeps it growing per ABI.
func VersionCode(v string) (int, error) {
	if !ValidVersion(v) {
		return 0, fmt.Errorf("release: version %q is not MAJOR.MINOR.PATCH", v)
	}
	var n [3]int
	for i, s := range strings.Split(v, ".") {
		n[i], _ = strconv.Atoi(s)
	}
	return n[0]*1_000_000 + n[1]*1_000 + n[2], nil
}

// ParseName splits the name of a published file of version v:
// kvn-<v>-<platform>-<arch><ext> (the app) or kvn-<v>-cli-<os>-<arch><ext>
// (the CLI).
func ParseName(v, name string) (platform, arch, kind string, err error) {
	bad := func(why string) (string, string, string, error) {
		return "", "", "", fmt.Errorf("release: file %q: %s (expected kvn-%s-[cli-]PLATFORM-ARCH.EXT)", name, why, v)
	}
	rest, ok := strings.CutPrefix(name, "kvn-"+v+"-")
	if !ok {
		return bad("no kvn-VERSION- prefix")
	}
	ext := ""
	for _, e := range Exts {
		if strings.HasSuffix(rest, e) {
			ext = e
			break
		}
	}
	if ext == "" {
		return bad("unknown extension")
	}
	rest = strings.TrimSuffix(rest, ext)
	kind = KindApp
	if r, ok := strings.CutPrefix(rest, "cli-"); ok {
		kind, rest = KindCLI, r
	}
	platform, arch, ok = strings.Cut(rest, "-")
	if !ok || !slices.Contains(Platforms, platform) || !slices.Contains(Archs, arch) {
		return bad("unknown platform or architecture")
	}
	return platform, arch, kind, nil
}

// Build scans dir (all regular files except the manifest and checksums
// are published files of version v) and returns its manifest. signers
// maps file names to their signing certificate digests.
func Build(dir, v, date, commit string, draft bool, signers map[string]string) (*Manifest, error) {
	if !ValidVersion(v) {
		return nil, fmt.Errorf("release: version %q is not MAJOR.MINOR.PATCH", v)
	}
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return nil, fmt.Errorf("release: date %q is not YYYY-MM-DD", date)
	}
	if !hexRE(40).MatchString(commit) {
		return nil, fmt.Errorf("release: commit %q is not a full git hash", commit)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Schema: Schema, Version: v, Date: date, Commit: commit, Draft: draft, Files: []File{}}
	for _, e := range ents {
		if e.Name() == ManifestName || e.Name() == SumsName {
			continue
		}
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("release: %s is not a regular file", e.Name())
		}
		p, a, k, err := ParseName(v, e.Name())
		if err != nil {
			return nil, err
		}
		size, sum, err := Digest(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		f := File{Name: e.Name(), Platform: p, Arch: a, Kind: k, Size: size, SHA256: sum}
		if s, ok := signers[e.Name()]; ok {
			f.SignerSHA256 = strings.ToLower(s)
		}
		m.Files = append(m.Files, f)
	}
	for name := range signers {
		if !slices.ContainsFunc(m.Files, func(f File) bool { return f.Name == name }) {
			return nil, fmt.Errorf("release: signer given for %s, which is not in %s", name, dir)
		}
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("release: no files in %s", dir)
	}
	m.sort()
	return m, m.Validate()
}

func (m *Manifest) sort() {
	slices.SortFunc(m.Files, func(a, b File) int { return strings.Compare(a.Name, b.Name) })
}

func hexRE(n int) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf("^[0-9a-f]{%d}$", n))
}

// Validate checks the manifest's fields (not the files).
func (m *Manifest) Validate() error {
	if m.Schema != Schema {
		return fmt.Errorf("release: schema %d, expected %d", m.Schema, Schema)
	}
	if !ValidVersion(m.Version) {
		return fmt.Errorf("release: version %q is not MAJOR.MINOR.PATCH", m.Version)
	}
	if _, err := time.Parse(time.DateOnly, m.Date); err != nil {
		return fmt.Errorf("release %s: date %q is not YYYY-MM-DD", m.Version, m.Date)
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("release %s: no files", m.Version)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		p, a, k, err := ParseName(m.Version, f.Name)
		if err != nil {
			return err
		}
		if p != f.Platform || a != f.Arch || k != f.Kind {
			return fmt.Errorf("release %s: %s: platform, arch or kind do not match the name", m.Version, f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("release %s: %s listed twice", m.Version, f.Name)
		}
		seen[f.Name] = true
		if f.Size <= 0 || !hexRE(64).MatchString(f.SHA256) {
			return fmt.Errorf("release %s: %s: bad size or sha256", m.Version, f.Name)
		}
		if f.SignerSHA256 != "" && !hexRE(64).MatchString(f.SignerSHA256) {
			return fmt.Errorf("release %s: %s: bad signer_sha256", m.Version, f.Name)
		}
	}
	return nil
}

// Write writes release.json and SHA256SUMS (the format of sha256sum and
// "shasum -a 256": digest, two spaces, name) into dir.
func (m *Manifest) Write(dir string) error {
	if err := m.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestName), append(b, '\n'), 0o644); err != nil {
		return err
	}
	var s strings.Builder
	for _, f := range m.Files {
		fmt.Fprintf(&s, "%s  %s\n", f.SHA256, f.Name)
	}
	return os.WriteFile(filepath.Join(dir, SumsName), []byte(s.String()), 0o644)
}

// Load reads the manifest of the release directory dir and checks it.
// With verify, it also checks that every listed file exists with the
// listed size and digest, that no other file is there, and that
// SHA256SUMS agrees with the manifest.
func Load(dir string, verify bool) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("release: %s: %w", filepath.Join(dir, ManifestName), err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if base := filepath.Base(filepath.Clean(dir)); base != m.Version {
		return nil, fmt.Errorf("release: directory %s holds version %s", dir, m.Version)
	}
	if !verify {
		return &m, nil
	}
	sums, err := readSums(filepath.Join(dir, SumsName))
	if err != nil {
		return nil, err
	}
	if len(sums) != len(m.Files) {
		return nil, fmt.Errorf("release %s: %s lists %d files, %s %d", m.Version, SumsName, len(sums), ManifestName, len(m.Files))
	}
	for _, f := range m.Files {
		if sums[f.Name] != f.SHA256 {
			return nil, fmt.Errorf("release %s: %s: %s and %s disagree", m.Version, f.Name, SumsName, ManifestName)
		}
		size, sum, err := Digest(filepath.Join(dir, f.Name))
		if err != nil {
			return nil, err
		}
		if size != f.Size || sum != f.SHA256 {
			return nil, fmt.Errorf("release %s: %s: size or SHA-256 differs from %s", m.Version, f.Name, ManifestName)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.Name() != ManifestName && e.Name() != SumsName && !slices.ContainsFunc(m.Files, func(f File) bool { return f.Name == e.Name() }) {
			return nil, fmt.Errorf("release %s: %s is not in %s", m.Version, e.Name(), ManifestName)
		}
	}
	return &m, nil
}

func readSums(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || !hexRE(64).MatchString(sum) || name == "" {
			return nil, fmt.Errorf("release: %s: bad line %q", path, sc.Text())
		}
		out[name] = sum
	}
	return out, sc.Err()
}

// Digest returns the size and the lowercase hex SHA-256 of a file.
func Digest(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Newer reports whether release version a is newer than b.
func Newer(a, b string) bool {
	c, ok := version.Compare(a, b)
	return ok && c > 0
}
