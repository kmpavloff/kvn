// Package fetch downloads lists by URL (docs/M5.md, 6.2) with the limits a
// hostile source cannot get around: https only with the certificate
// checked, at most three redirects and each to https, no private or local
// hosts (CheckListURL, for the URL and every redirect), at most 8 MiB
// after decompression, a gzip compression ratio of at most 20, a 60 s
// deadline and a 20 s idle timeout, and conditional requests
// (ETag/If-Modified-Since).
//
// A Fetcher has no network of its own: it dials only with the function it
// was made with (New), and the app's core gives it the tunnel's
// (kvn/core/client): a list is never downloaded past the tunnel. Errors
// name what went wrong, never the URL (it is the user's).
package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
)

// Limits of a download (docs/M5.md, 6.2).
const (
	MaxRedirects = 3
	MaxBytes     = routing.MaxFileBytes // after decompression
	MaxRatio     = 20                   // gzip: decompressed / compressed
	Timeout      = 60 * time.Second
	Idle         = 20 * time.Second
	// ratioFloor: below this much decompressed data the ratio is not
	// checked (tiny bodies compress badly or absurdly well; neither hurts).
	ratioFloor = 256 << 10
)

// idleTimeout and timeout are Idle and Timeout (tests shorten them).
var idleTimeout, timeout = Idle, Timeout

// Error codes (Error.Code).
const (
	// CodeRefused: the URL or a redirect is not allowed (not https, a
	// private or local host, too many redirects).
	CodeRefused = "url_refused"
	// CodeFailed: the download did not succeed (no connection, TLS, an
	// HTTP status, a timeout, a broken body).
	CodeFailed = "fetch_failed"
)

// Error is a failed download. Its message names the cause, not the URL.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func failed(format string, a ...any) error {
	return &Error{Code: CodeFailed, Err: fmt.Errorf(format, a...)}
}

// DialFunc opens a connection to addr ("host:port", the name unresolved).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Fetcher downloads through one dial function.
type Fetcher struct {
	dial DialFunc
	// RootCAs replaces the system's roots (tests only).
	RootCAs *x509.CertPool
	// UserAgent is sent with every request (a generic name: nothing about
	// the device).
	UserAgent string
}

// New returns a Fetcher that dials only with dial; it panics without one:
// there is no default way out.
func New(dial DialFunc) *Fetcher {
	if dial == nil {
		panic("fetch: no dial function")
	}
	return &Fetcher{dial: dial, UserAgent: "kvn"}
}

// Request is a download, conditional if the last copy's validators are
// given.
type Request struct {
	URL          string
	ETag         string
	LastModified string
}

// Response is a finished download.
type Response struct {
	// Body is the decompressed body (nil if NotModified).
	Body []byte
	// ETag and LastModified are the validators for the next request.
	ETag         string
	LastModified string
	// NotModified: the source says the last copy is current (304).
	NotModified bool
}

// Progress is told the bytes read so far and the size the server gave
// (-1 if none).
type Progress func(done, total int64)

// Get downloads r.URL.
func (f *Fetcher) Get(ctx context.Context, r Request, progress Progress) (*Response, error) {
	if err := routing.CheckListURL(r.URL); err != nil {
		return nil, &Error{Code: CodeRefused, Err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		// The only way out: no proxy from the environment, no default
		// dialer.
		Proxy:                  nil,
		DialContext:            f.dial,
		TLSClientConfig:        &tls.Config{RootCAs: f.RootCAs, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		DisableCompression:     true, // decompressed here, within the limits
		TLSHandshakeTimeout:    idleTimeout,
		ResponseHeaderTimeout:  idleTimeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > MaxRedirects {
			return &Error{Code: CodeRefused, Err: fmt.Errorf("more than %d redirects", MaxRedirects)}
		}
		if err := routing.CheckRedirectURL(req.URL.String()); err != nil {
			return &Error{Code: CodeRefused, Err: fmt.Errorf("redirect: %w", err)}
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, &Error{Code: CodeRefused, Err: errors.New("URL does not parse")}
	}
	req.Header.Set("User-Agent", f.UserAgent)
	req.Header.Set("Accept-Encoding", "gzip")
	conditional := r.ETag != "" || r.LastModified != ""
	if r.ETag != "" {
		req.Header.Set("If-None-Match", r.ETag)
	}
	if r.LastModified != "" {
		req.Header.Set("If-Modified-Since", r.LastModified)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, clean(err)
	}
	defer resp.Body.Close()
	out := &Response{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}
	switch {
	case resp.StatusCode == http.StatusNotModified && conditional:
		out.NotModified = true
		if out.ETag == "" {
			out.ETag = r.ETag
		}
		if out.LastModified == "" {
			out.LastModified = r.LastModified
		}
		return out, nil
	case resp.StatusCode != http.StatusOK:
		return nil, failed("HTTP status %d", resp.StatusCode)
	}
	body, err := readBody(resp, cancel, progress)
	if err != nil {
		return nil, err
	}
	out.Body = body
	return out, nil
}

// readBody reads the body within the limits: MaxBytes after decompression,
// the compression ratio, the idle timeout.
func readBody(resp *http.Response, cancel context.CancelFunc, progress Progress) ([]byte, error) {
	idle := time.AfterFunc(idleTimeout, cancel)
	defer idle.Stop()
	raw := &countReader{r: resp.Body, idle: idle, progress: progress, total: resp.ContentLength}
	br := &peekReader{r: raw}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	var src io.Reader = br
	switch enc {
	case "", "identity":
		// A gzip file served as it is (list.txt.gz) is decompressed too.
		if magic, _ := br.peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
			enc = "gzip"
		}
	case "gzip", "x-gzip":
		enc = "gzip"
	default:
		return nil, failed("unsupported content encoding")
	}
	if enc == "gzip" {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, failed("broken gzip body: %w", noURL(err))
		}
		src = &ratioReader{r: zr, raw: raw}
	}
	b, err := io.ReadAll(io.LimitReader(src, MaxBytes+1))
	if err != nil {
		if le := (*profile.LimitError)(nil); errors.As(err, &le) {
			return nil, le
		}
		return nil, clean(err)
	}
	if len(b) > MaxBytes {
		return nil, &profile.LimitError{What: "bytes", N: len(b), Max: MaxBytes, Key: profile.LimitFileBytes}
	}
	if raw.n > MaxBytes {
		return nil, &profile.LimitError{What: "bytes", N: int(raw.n), Max: MaxBytes, Key: profile.LimitFileBytes}
	}
	return b, nil
}

// countReader counts the bytes of the body as sent, keeps the idle timer
// from firing while data comes, and reports progress.
type countReader struct {
	r        io.Reader
	n        int64
	idle     *time.Timer
	progress Progress
	total    int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		c.idle.Reset(idleTimeout)
		if c.progress != nil {
			c.progress(c.n, c.total)
		}
	}
	if c.n > MaxBytes {
		return n, &profile.LimitError{What: "bytes", N: int(c.n), Max: MaxBytes, Key: profile.LimitFileBytes}
	}
	return n, err
}

// peekReader lets the first bytes be looked at before reading.
type peekReader struct {
	r   io.Reader
	buf []byte
}

func (p *peekReader) peek(n int) ([]byte, error) {
	for len(p.buf) < n {
		b := make([]byte, n-len(p.buf))
		k, err := p.r.Read(b)
		p.buf = append(p.buf, b[:k]...)
		if err != nil {
			return p.buf, err
		}
	}
	return p.buf[:n], nil
}

func (p *peekReader) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.r.Read(b)
}

// ratioReader refuses a body that decompresses to more than MaxRatio
// times what came over the wire (a "bomb").
type ratioReader struct {
	r   io.Reader
	raw *countReader
	n   int64
}

func (z *ratioReader) Read(p []byte) (int, error) {
	n, err := z.r.Read(p)
	z.n += int64(n)
	if z.n > ratioFloor && z.n > MaxRatio*z.raw.n {
		return n, &profile.LimitError{What: "times the compressed size", N: int(z.n / max(z.raw.n, 1)), Max: MaxRatio, Key: profile.LimitGzipRatio}
	}
	return n, err
}

// clean turns an error of the HTTP client into an Error without the URL.
func clean(err error) error {
	var fe *Error
	if errors.As(err, &fe) {
		return fe
	}
	var le *profile.LimitError
	if errors.As(err, &le) {
		return le
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return failed("timed out")
	case errors.Is(err, context.Canceled):
		return &Error{Code: CodeFailed, Err: fmt.Errorf("cancelled, or no data for %s: %w", idleTimeout, context.Canceled)}
	}
	return failed("%w", noURL(err))
}

// noURL strips the URL that net/http puts into its errors.
func noURL(err error) error {
	var ue *url.Error
	for errors.As(err, &ue) {
		err = ue.Err
	}
	return err
}
