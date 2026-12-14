package xraydist

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kvn/internal/version"
)

// fakeArchive returns a zip with an "xray" entry and other files, and the
// asset describing it.
func fakeArchive(t *testing.T, name string) ([]byte, []byte, version.XrayAsset) {
	t.Helper()
	bin := bytes.Repeat([]byte("xray-binary "), 10000)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct {
		name string
		data []byte
	}{{"geoip.dat", []byte("geoip")}, {"xray", bin}, {"README.md", []byte("readme")}} {
		w, err := zw.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(f.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	return data, bin, version.XrayAsset{Name: name, SHA256: sha256Hex(data), BinarySHA256: sha256Hex(bin)}
}

func collect() (func(string), func() string) {
	var msgs []string
	return func(m string) { msgs = append(msgs, m) }, func() string { return strings.Join(msgs, "\n") }
}

// server serves body for /<name> and counts requests.
func server(t *testing.T, name string, body []byte) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/"+name {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func urlOf(srv *httptest.Server) func(string) string {
	return func(asset string) string { return srv.URL + "/" + asset }
}

func noParts(t *testing.T, dir string) {
	t.Helper()
	parts, _ := filepath.Glob(filepath.Join(dir, "*.part"))
	if len(parts) > 0 {
		t.Fatalf("leftover temp files: %v", parts)
	}
}

func TestOverrideHit(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	over := t.TempDir()
	os.WriteFile(filepath.Join(over, a.Name), data, 0o644)
	srv, hits := server(t, a.Name, data)
	cache := filepath.Join(t.TempDir(), "cache")
	s := &Source{Override: over, Cache: cache, URL: urlOf(srv)}
	prog, msgs := collect()
	got, err := s.Archive(context.Background(), a, prog)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("archive: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("downloaded despite the override")
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("cache created for an override hit")
	}
	if !strings.Contains(msgs(), "using "+filepath.Join(over, a.Name)) {
		t.Fatalf("progress: %s", msgs())
	}
}

func TestOverrideBadChecksum(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	over := t.TempDir()
	bad := append([]byte{}, data...)
	bad[len(bad)/2] ^= 1
	os.WriteFile(filepath.Join(over, a.Name), bad, 0o644)
	srv, hits := server(t, a.Name, data)
	s := &Source{Override: over, Cache: t.TempDir(), URL: urlOf(srv)}
	_, err := s.Archive(context.Background(), a, nil)
	if err == nil || !strings.Contains(err.Error(), "expected "+a.SHA256) || !strings.Contains(err.Error(), EnvOverride) {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("fell back to a download")
	}
	// The bad file is left alone: it is the user's.
	if b, _ := os.ReadFile(filepath.Join(over, a.Name)); !bytes.Equal(b, bad) {
		t.Fatal("override file modified")
	}
}

func TestMissDownloadsThenHits(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	srv, hits := server(t, a.Name, data)
	cache := filepath.Join(t.TempDir(), "c", version.Xray)
	// The override dir exists but lacks the asset.
	s := &Source{Override: t.TempDir(), Cache: cache, URL: urlOf(srv), ProgressEvery: time.Nanosecond}
	var last [2]int64
	s.Bytes = func(asset string, done, total int64) {
		if asset != a.Name || done > total && total >= 0 {
			t.Errorf("bytes %s %d/%d", asset, done, total)
		}
		last = [2]int64{done, total}
	}
	prog, msgs := collect()
	got, err := s.Archive(context.Background(), a, prog)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("archive: %v", err)
	}
	if last != [2]int64{int64(len(data)), int64(len(data))} {
		t.Fatalf("last byte progress %v, archive %d bytes", last, len(data))
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d", hits.Load())
	}
	if b, err := os.ReadFile(filepath.Join(cache, a.Name)); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("cached file: %v", err)
	}
	if !strings.Contains(msgs(), "downloading "+srv.URL) || !strings.Contains(msgs(), "sha256 verified") {
		t.Fatalf("progress: %s", msgs())
	}
	noParts(t, cache)
	// Second call: cache hit, no request.
	if _, err := s.Archive(context.Background(), a, nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatal("cache not used")
	}
}

func TestDownloadBadChecksum(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	bad := append([]byte{}, data...)
	bad[10] ^= 1
	srv, _ := server(t, a.Name, bad)
	cache := t.TempDir()
	s := &Source{Cache: cache, URL: urlOf(srv)}
	_, err := s.Archive(context.Background(), a, nil)
	if err == nil || !strings.Contains(err.Error(), "expected "+a.SHA256) || !strings.Contains(err.Error(), "not used") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(cache, a.Name)); !os.IsNotExist(err) {
		t.Fatal("archive with a wrong digest stored in the cache")
	}
	noParts(t, cache)
}

func TestCachedBadChecksumIsReplaced(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	srv, hits := server(t, a.Name, data)
	cache := t.TempDir()
	os.WriteFile(filepath.Join(cache, a.Name), []byte("tampered"), 0o600)
	s := &Source{Cache: cache, URL: urlOf(srv)}
	prog, msgs := collect()
	got, err := s.Archive(context.Background(), a, prog)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("archive: %v", err)
	}
	if hits.Load() != 1 || !strings.Contains(msgs(), "expected "+a.SHA256) || !strings.Contains(msgs(), "downloading again") {
		t.Fatalf("hits %d, progress: %s", hits.Load(), msgs())
	}
	if b, _ := os.ReadFile(filepath.Join(cache, a.Name)); !bytes.Equal(b, data) {
		t.Fatal("cache not repaired")
	}
}

func TestHTTPError(t *testing.T) {
	_, _, a := fakeArchive(t, "Xray-test.zip")
	srv, _ := server(t, "other.zip", nil)
	cache := t.TempDir()
	_, err := (&Source{Cache: cache, URL: urlOf(srv)}).Archive(context.Background(), a, nil)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v", err)
	}
	noParts(t, cache)
}

// interruptingServer sends half of body and then waits until the request
// is cancelled or release is closed.
func interruptingServer(t *testing.T, body []byte, release chan struct{}) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		w.Write(body[:len(body)/2])
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv
}

func TestCancelledDownloadLeavesNothing(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	srv := interruptingServer(t, data, make(chan struct{}))
	cache := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Source{Cache: cache, URL: urlOf(srv), ProgressEvery: time.Nanosecond}
	started := make(chan struct{}, 1)
	prog := func(m string) {
		if strings.HasPrefix(m, "downloaded ") {
			select {
			case started <- struct{}{}:
			default:
			}
		}
	}
	errc := make(chan error, 1)
	go func() {
		_, err := s.Archive(ctx, a, prog)
		errc <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("download did not start")
	}
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel not honoured")
	}
	if _, err := os.Stat(filepath.Join(cache, a.Name)); !os.IsNotExist(err) {
		t.Fatal("partial archive left in the cache")
	}
	noParts(t, cache)
}

func TestStalledDownload(t *testing.T) {
	data, _, a := fakeArchive(t, "Xray-test.zip")
	srv := interruptingServer(t, data, make(chan struct{}))
	cache := t.TempDir()
	s := &Source{Cache: cache, URL: urlOf(srv), StallTimeout: 300 * time.Millisecond}
	_, err := s.Archive(context.Background(), a, nil)
	if err == nil || !strings.Contains(err.Error(), "no data for 300ms") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(cache, a.Name)); !os.IsNotExist(err) {
		t.Fatal("partial archive left in the cache")
	}
	noParts(t, cache)
}

func TestNoCacheNoDownload(t *testing.T) {
	_, _, a := fakeArchive(t, "Xray-test.zip")
	_, err := (&Source{Override: t.TempDir()}).Archive(context.Background(), a, nil)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestExtract(t *testing.T) {
	data, bin, _ := fakeArchive(t, "x.zip")
	got, err := Extract(data, "xray")
	if err != nil || !bytes.Equal(got, bin) {
		t.Fatalf("extract: %v", err)
	}
	if _, err := Extract(data, "missing"); err == nil {
		t.Fatal("missing entry not reported")
	}
}

func TestStaleParts(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "a.zip.123.part")
	fresh := filepath.Join(dir, "a.zip.456.part")
	os.WriteFile(old, nil, 0o600)
	os.WriteFile(fresh, nil, 0o600)
	past := time.Now().Add(-2 * time.Hour)
	os.Chtimes(old, past, past)
	removeStale(dir, "a.zip")
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale part kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh part removed")
	}
}

// TestPinnedBinaries checks the pinned binary digests against the real
// release archives when KVN_XRAY_CACHE holds them (no download).
func TestPinnedBinaries(t *testing.T) {
	dir := os.Getenv(EnvOverride)
	if dir == "" {
		t.Skip("KVN_XRAY_CACHE not set")
	}
	s := &Source{Override: dir} // no cache: never downloads
	for arch, a := range version.XrayAssets {
		if _, err := os.Stat(filepath.Join(dir, a.Name)); err != nil {
			t.Logf("%s: %v; skipped", arch, err)
			continue
		}
		bin, err := s.NodeBinary(context.Background(), arch, nil)
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		t.Logf("%s: %s, xray %d bytes, sha256 ok", arch, a.Name, len(bin))
	}
}
