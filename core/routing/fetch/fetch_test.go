package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kvn/core/profile"
)

// tunnel is a fake tunnel: every connection, whatever its name, goes to
// the test server; it records the addresses it was asked for (names stay
// unresolved: the node resolves them).
type tunnel struct {
	target string
	mu     sync.Mutex
	addrs  []string
}

func (t *tunnel) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	t.mu.Lock()
	t.addrs = append(t.addrs, addr)
	t.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, t.target)
}

func (t *tunnel) asked() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string{}, t.addrs...)
}

// server is a TLS test server; its certificate is for example.com.
func server(t *testing.T, h http.Handler) (*Fetcher, *tunnel) {
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tn := &tunnel{target: srv.Listener.Addr().String()}
	f := New(tn.dial)
	f.RootCAs = x509.NewCertPool()
	f.RootCAs.AddCert(srv.Certificate())
	return f, tn
}

func get(f *Fetcher, path string) (*Response, error) {
	return f.Get(context.Background(), Request{URL: "https://example.com" + path}, nil)
}

func code(err error) string {
	var fe *Error
	var le *profile.LimitError
	switch {
	case errors.As(err, &le):
		return "limit:" + le.Key
	case errors.As(err, &fe):
		return fe.Code
	}
	return fmt.Sprint(err)
}

func TestNoDialNoFetcher(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("New(nil) made a fetcher")
		}
	}()
	New(nil)
}

func TestConditional(t *testing.T) {
	var hits atomic.Int32
	f, tn := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("User-Agent") != "kvn" {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Fri, 18 Dec 2026 18:10:03 GMT")
		fmt.Fprint(w, "example.org\n")
	}))
	r, err := get(f, "/list.txt")
	if err != nil || string(r.Body) != "example.org\n" || r.ETag != `"v1"` || r.NotModified {
		t.Fatalf("first: %+v %v", r, err)
	}
	r, err = f.Get(context.Background(), Request{URL: "https://example.com/list.txt", ETag: r.ETag, LastModified: r.LastModified}, nil)
	if err != nil || !r.NotModified || r.Body != nil || r.ETag != `"v1"` || r.LastModified == "" {
		t.Fatalf("second: %+v %v", r, err)
	}
	// Every connection went through the tunnel, to the name, unresolved.
	for _, a := range tn.asked() {
		if a != "example.com:443" {
			t.Fatalf("dialled %q", a)
		}
	}
	if len(tn.asked()) == 0 || hits.Load() != 2 {
		t.Fatalf("dials %v, hits %d", tn.asked(), hits.Load())
	}
}

func TestRedirects(t *testing.T) {
	f, _ := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		switch {
		case r.URL.Path == "/ok":
			fmt.Fprint(w, "example.org\n")
		case r.URL.Path == "/to-http":
			http.Redirect(w, r, "http://example.com/ok", http.StatusFound)
		case r.URL.Path == "/to-ip":
			http.Redirect(w, r, "https://127.0.0.1/ok", http.StatusFound)
		case r.URL.Path == "/to-api":
			http.Redirect(w, r, "https://api.kvn.invalid/ok", http.StatusFound)
		case r.URL.Path == "/to-local":
			http.Redirect(w, r, "https://printer.local/ok", http.StatusMovedPermanently)
		default:
			if _, err := fmt.Sscanf(r.URL.Path, "/r%d", &n); err != nil {
				http.NotFound(w, r)
				return
			}
			next := fmt.Sprintf("/r%d", n-1)
			if n == 1 {
				next = "/ok"
			}
			http.Redirect(w, r, next, http.StatusFound)
		}
	}))
	if r, err := get(f, "/r3"); err != nil || string(r.Body) != "example.org\n" {
		t.Fatalf("3 redirects: %v", err)
	}
	for path, want := range map[string]string{"/r4": CodeRefused, "/to-http": CodeRefused, "/to-ip": CodeRefused,
		"/to-api": CodeRefused, "/to-local": CodeRefused, "/missing-secret-path": CodeFailed} {
		_, err := get(f, path)
		if code(err) != want {
			t.Errorf("%s: %v, want %s", path, err, want)
		}
		if err != nil && (strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), "secret")) {
			t.Errorf("%s: the error names the URL: %v", path, err)
		}
	}
}

// A URL that is not allowed is refused before anything is dialled.
func TestRefusedURL(t *testing.T) {
	f, tn := server(t, http.NotFoundHandler())
	for _, u := range []string{"http://example.com/x", "https://localhost/x", "https://10.0.0.1/x", "https://api.kvn.invalid/x"} {
		if _, err := f.Get(context.Background(), Request{URL: u}, nil); code(err) != CodeRefused {
			t.Errorf("%s: %v", u, err)
		}
	}
	if len(tn.asked()) != 0 {
		t.Fatalf("dialled %v", tn.asked())
	}
}

// The certificate is checked: the system's roots do not know the test CA.
func TestCertificateChecked(t *testing.T) {
	f, tn := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "example.org\n") }))
	f.RootCAs = nil
	_, err := get(f, "/x")
	if code(err) != CodeFailed || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unknown CA: %v", err)
	}
	if len(tn.asked()) == 0 {
		t.Fatal("not dialled")
	}
	// A name the certificate is not for.
	f, _ = server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "example.org\n") }))
	if _, err := f.Get(context.Background(), Request{URL: "https://lists.example.net/x"}, nil); code(err) != CodeFailed {
		t.Fatalf("wrong name: %v", err)
	}
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestSizeAndBombs(t *testing.T) {
	// A list that compresses as lists do (a few times).
	var list bytes.Buffer
	for i := 0; list.Len() < 2<<20; i++ {
		fmt.Fprintf(&list, "site%d.example%d.org\n", i*7919, i%1013)
	}
	listGz := gz(list.Bytes())
	bomb := gz(make([]byte, 7<<20))
	var progress atomic.Int64
	f, _ := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			w.Write(bytes.Repeat([]byte("a"), MaxBytes))
		case "/big":
			w.Write(bytes.Repeat([]byte("a"), MaxBytes+1))
		case "/endless":
			chunk := bytes.Repeat([]byte("example.org\n"), 4096)
			for r.Context().Err() == nil {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "/list.gz":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(listGz)
		case "/raw.txt.gz":
			w.Write(listGz) // a .gz file served as it is
		case "/bomb":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(bomb)
		case "/bomb.gz":
			w.Write(bomb)
		case "/broken":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write([]byte("not gzip at all"))
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			w.Write([]byte("x"))
		}
	}))
	if r, err := get(f, "/exact"); err != nil || len(r.Body) != MaxBytes {
		t.Fatalf("exactly the limit: %v", err)
	}
	for _, path := range []string{"/big", "/endless"} {
		if _, err := get(f, path); code(err) != "limit:"+profile.LimitFileBytes {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/list.gz", "/raw.txt.gz"} {
		r, err := f.Get(context.Background(), Request{URL: "https://example.com" + path}, func(done, total int64) { progress.Store(done) })
		if err != nil || !bytes.Equal(r.Body, list.Bytes()) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if progress.Load() != int64(len(listGz)) {
		t.Fatalf("progress %d of %d", progress.Load(), len(listGz))
	}
	for _, path := range []string{"/bomb", "/bomb.gz"} {
		if _, err := get(f, path); code(err) != "limit:"+profile.LimitGzipRatio {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/broken", "/br"} {
		if _, err := get(f, path); code(err) != CodeFailed {
			t.Errorf("%s: %v", path, err)
		}
	}
	t.Logf("list: %d bytes, gzip %d (ratio %.1f)", list.Len(), len(listGz), float64(list.Len())/float64(len(listGz)))
}

func TestTimeouts(t *testing.T) {
	saved, savedT := idleTimeout, timeout
	idleTimeout, timeout = 300*time.Millisecond, 2*time.Second
	defer func() { idleTimeout, timeout = saved, savedT }()
	f, _ := server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stall":
			w.Write([]byte("example.org\n"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		case "/slow":
			// Data keeps coming, but the whole takes longer than the
			// deadline.
			for i := 0; i < 40 && r.Context().Err() == nil; i++ {
				w.Write([]byte("example.org\n"))
				w.(http.Flusher).Flush()
				time.Sleep(100 * time.Millisecond)
			}
		case "/no-headers":
			time.Sleep(time.Second)
		}
	}))
	for _, path := range []string{"/stall", "/slow", "/no-headers"} {
		start := time.Now()
		if _, err := get(f, path); code(err) != CodeFailed {
			t.Errorf("%s: %v", path, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s took %s", path, d)
		}
	}
}
