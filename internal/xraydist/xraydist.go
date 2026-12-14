// Package xraydist obtains the pinned xray-core release on the admin
// machine. Nodes never download xray themselves (a node may be in a network
// that cannot reach GitHub): the admin side verifies the release archive
// against the pinned digest, keeps it in a cache, and the provisioner
// uploads the xray executable over SSH (docs/ARCHITECTURE.md, section 7).
//
// Lookup order for an archive: the override directory (KVN_XRAY_CACHE),
// then the cache, then a download from the GitHub release into the cache.
// A file with a wrong digest is never used.
package xraydist

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kvn/internal/version"
)

// EnvOverride names the environment variable with the override directory.
const EnvOverride = "KVN_XRAY_CACHE"

// BinaryName is the executable inside a release archive.
const BinaryName = "xray"

// maxBinary caps what Extract reads from one archive entry.
const maxBinary = 256 << 20

// Source finds or downloads release archives.
type Source struct {
	// Override is a directory searched first for archives named exactly as
	// the release assets (e.g. Xray-linux-64.zip). It is only read. A file
	// there with a wrong digest is an error: it was put there on purpose.
	Override string
	// Cache is the download cache of the pinned version (see CacheDir). An
	// archive there with a wrong digest is reported, removed and downloaded
	// again. Empty: no cache and no download.
	Cache string
	// URL returns the download URL of an asset (default version.XrayURL).
	URL func(asset string) string
	// Client does the download (default: proxy from the environment,
	// connect and header timeouts, no overall timeout).
	Client *http.Client
	// StallTimeout aborts a download that receives nothing for this long
	// (default 60s).
	StallTimeout time.Duration
	// ProgressEvery is the minimum interval between download progress
	// messages (default 5s).
	ProgressEvery time.Duration
	// Bytes, if set, receives download progress as numbers (total is -1
	// when the server does not send a length): at the same moments as the
	// progress messages, and once more when the archive is complete.
	Bytes func(asset string, done, total int64)
}

// CacheDir is the cache of the pinned xray version in an admin home.
func CacheDir(home string) string {
	return filepath.Join(home, "cache", "xray", version.Xray)
}

// ForHome returns the source the CLI uses: KVN_XRAY_CACHE, then the cache
// in the admin home.
func ForHome(home string) *Source {
	return &Source{Override: os.Getenv(EnvOverride), Cache: CacheDir(home)}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mismatch describes a file whose digest is not the pinned one.
func mismatch(what string, got string, a version.XrayAsset) error {
	return fmt.Errorf("%s has SHA-256 %s, expected %s (pinned for xray %s)", what, got, a.SHA256, version.Xray)
}

// Archive returns the content of the release archive a, verified against
// a.SHA256. progress (may be nil) receives human-readable messages about
// where the archive comes from and how a download is going.
func (s *Source) Archive(ctx context.Context, a version.XrayAsset, progress func(string)) ([]byte, error) {
	if progress == nil {
		progress = func(string) {}
	}
	if a.Name == "" || a.Name != filepath.Base(a.Name) || strings.ContainsAny(a.Name, `/\`) {
		return nil, fmt.Errorf("xraydist: bad asset name %q", a.Name)
	}
	if s.Override != "" {
		p := filepath.Join(s.Override, a.Name)
		data, err := os.ReadFile(p)
		switch {
		case err == nil:
			if got := sha256Hex(data); got != a.SHA256 {
				return nil, fmt.Errorf("%w; not using it (fix or remove the file, or unset %s)", mismatch(p, got, a), EnvOverride)
			}
			progress("using " + p + " (sha256 verified)")
			return data, nil
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
		progress(fmt.Sprintf("%s not found in %s=%s", a.Name, EnvOverride, s.Override))
	}
	if s.Cache == "" {
		return nil, fmt.Errorf("xray archive %s not found in %s=%q and no cache configured", a.Name, EnvOverride, s.Override)
	}
	p := filepath.Join(s.Cache, a.Name)
	data, err := os.ReadFile(p)
	switch {
	case err == nil:
		got := sha256Hex(data)
		if got == a.SHA256 {
			progress("using cached " + p + " (sha256 verified)")
			return data, nil
		}
		progress(mismatch("cached "+p, got, a).Error() + "; removing it and downloading again")
		if err := os.Remove(p); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return s.download(ctx, a, p, progress)
}

var errStalled = errors.New("download stalled")

// download fetches a into path: into a temporary file in the same
// directory, renamed into place only after the digest matched. On any
// error, including cancellation, nothing is left at path.
func (s *Source) download(ctx context.Context, a version.XrayAsset, path string, progress func(string)) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	removeStale(dir, a.Name)
	url := version.XrayURL(a.Name)
	if s.URL != nil {
		url = s.URL(a.Name)
	}
	stall := s.StallTimeout
	if stall <= 0 {
		stall = 60 * time.Second
	}
	every := s.ProgressEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	client := s.Client
	if client == nil {
		client = defaultClient
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := time.AfterFunc(stall, func() { cancel(errStalled) })
	defer timer.Stop()
	fail := func(err error) error {
		if errors.Is(context.Cause(ctx), errStalled) {
			err = fmt.Errorf("no data for %s", stall)
		}
		return fmt.Errorf("download %s: %w", url, err)
	}

	progress("downloading " + url)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fail(fmt.Errorf("HTTP %s", resp.Status))
	}

	f, err := os.CreateTemp(dir, a.Name+".*.part")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(tmp)
		}
	}()
	var buf bytes.Buffer
	if resp.ContentLength > 0 {
		buf.Grow(int(min(resp.ContentLength, 1<<30)))
	}
	h := sha256.New()
	pr := &progressReader{r: resp.Body, onRead: func() { timer.Reset(stall) },
		report: func(n int64, rate float64) {
			progress(fmt.Sprintf("downloaded %s of %s (%s/s)", mb(n), mbTotal(resp.ContentLength), kb(rate)))
			if s.Bytes != nil {
				s.Bytes(a.Name, n, max(resp.ContentLength, -1))
			}
		}, every: every, start: time.Now()}
	pr.last = pr.start
	n, err := io.Copy(io.MultiWriter(f, h, &buf), pr)
	if err != nil {
		return nil, fail(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		return nil, fmt.Errorf("%w; not used", mismatch("downloaded "+url, got, a))
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	done = true
	if s.Bytes != nil {
		s.Bytes(a.Name, n, n)
	}
	progress(fmt.Sprintf("downloaded %s (%s, sha256 verified) to %s", a.Name, mb(n), path))
	return buf.Bytes(), nil
}

// removeStale deletes leftovers of downloads killed before they could
// clean up. Fresh ones may belong to a concurrent download.
func removeStale(dir, name string) {
	parts, _ := filepath.Glob(filepath.Join(dir, name+".*.part"))
	for _, p := range parts {
		if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) > time.Hour {
			os.Remove(p)
		}
	}
}

var defaultClient = &http.Client{Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout:   30 * time.Second,
	ResponseHeaderTimeout: 60 * time.Second,
	ForceAttemptHTTP2:     true,
}}

type progressReader struct {
	r          io.Reader
	onRead     func()
	report     func(n int64, rate float64)
	every      time.Duration
	n          int64
	start      time.Time
	last       time.Time
	lastReport int64
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.onRead()
		p.n += int64(n)
		if now := time.Now(); now.Sub(p.last) >= p.every {
			rate := float64(p.n-p.lastReport) / now.Sub(p.last).Seconds()
			p.report(p.n, rate)
			p.last, p.lastReport = now, p.n
		}
	}
	return n, err
}

func mb(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }

func mbTotal(n int64) string {
	if n <= 0 {
		return "?"
	}
	return mb(n)
}

func kb(rate float64) string { return fmt.Sprintf("%.0f KB", rate/1e3) }

// Extract returns the regular file name at the top level of a zip archive.
func Extract(archive []byte, name string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.Name != name || !f.Mode().IsRegular() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, maxBinary+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxBinary {
			return nil, fmt.Errorf("%s in archive is larger than %d bytes", name, maxBinary)
		}
		return b, nil
	}
	return nil, fmt.Errorf("%s not found in archive", name)
}

// NodeBinary returns the xray executable for a node GOARCH (amd64, arm64):
// taken from the verified release archive and checked against the pinned
// binary digest.
func (s *Source) NodeBinary(ctx context.Context, goarch string, progress func(string)) ([]byte, error) {
	a, ok := version.XrayAssets[goarch]
	if !ok || a.BinarySHA256 == "" {
		return nil, fmt.Errorf("no pinned xray build for linux/%s", goarch)
	}
	data, err := s.Archive(ctx, a, progress)
	if err != nil {
		return nil, err
	}
	bin, err := Extract(data, BinaryName)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.Name, err)
	}
	if got := sha256Hex(bin); got != a.BinarySHA256 {
		return nil, fmt.Errorf("%s in %s has SHA-256 %s, expected %s (pinned for xray %s)", BinaryName, a.Name, got, a.BinarySHA256, version.Xray)
	}
	return bin, nil
}
