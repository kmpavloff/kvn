package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/presets"
	"kvn/internal/clientapi"
	"kvn/internal/model"
)

// testCA makes a CA and a server certificate for names.
func testCA(t *testing.T, names ...string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kvn test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// listNet is the world behind a fake tunnel: list sources (one TLS
// server for every host) and the node's client API (any answer: the node
// is there). Every connection the tunnel carries is recorded.
type listNet struct {
	t       *testing.T
	sources *httptest.Server
	api     *httptest.Server
	roots   *x509.CertPool
	mu      sync.Mutex
	files   map[string]string // path → body
	status  int
	down    atomic.Bool // the node does not answer
	dials   []string
	conns   atomic.Int32 // connections the sources got
	opened  atomic.Int32 // tunnels opened
}

func newListNet(t *testing.T) *listNet {
	n := &listNet{t: t, files: map[string]string{}, status: http.StatusOK}
	hosts := []string{"lists.example.org"}
	for _, p := range presets.All() {
		for _, s := range p.Sources {
			for _, u := range s.URLs {
				h := strings.TrimPrefix(u, "https://")
				hosts = append(hosts, h[:strings.IndexByte(h, '/')])
			}
		}
	}
	roots, cert := testCA(t, hosts...)
	n.roots = roots
	n.sources = httptest.NewUnstartedServer(http.HandlerFunc(n.serve))
	n.sources.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	n.sources.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			n.conns.Add(1)
		}
	}
	n.sources.StartTLS()
	n.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"code":"unauthorized"}`, http.StatusUnauthorized)
	}))
	t.Cleanup(func() { n.sources.Close(); n.api.Close() })
	return n
}

func (n *listNet) serve(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	body, ok := n.files[r.Host+r.URL.Path]
	status := n.status
	n.mu.Unlock()
	etag := fmt.Sprintf(`"%x"`, len(body)*31+int(body[0]))
	switch {
	case status != http.StatusOK:
		w.WriteHeader(status)
	case !ok:
		http.NotFound(w, r)
	case r.Header.Get("If-None-Match") == etag:
		w.WriteHeader(http.StatusNotModified)
	default:
		w.Header().Set("ETag", etag)
		fmt.Fprint(w, body)
	}
}

func (n *listNet) set(hostPath, body string) {
	n.mu.Lock()
	n.files[hostPath] = body
	n.mu.Unlock()
}

// tunnel is the Accesses' tunnel: through it the node's API and the
// sources are reached; with the node down, nothing.
func (n *listNet) tunnel(string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	n.opened.Add(1)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		n.mu.Lock()
		n.dials = append(n.dials, addr)
		n.mu.Unlock()
		if n.down.Load() {
			return nil, errors.New("connection closed by server")
		}
		var d net.Dialer
		if addr == clientapi.ServiceAddr {
			return d.DialContext(ctx, network, n.api.Listener.Addr().String())
		}
		return d.DialContext(ctx, network, n.sources.Listener.Addr().String())
	}, func() {}, nil
}

// enrolledAccess accepts an invite and switches the tunnel to the list
// world.
func enrolledAccess(t *testing.T, n *listNet) (*Accesses, *Client) {
	h := newHarness(t)
	link := h.setup(model.ClientActive)
	a := openAccesses(t, t.TempDir(), routeTo(h))
	id, _, err := a.Accept(link)
	if err != nil {
		t.Fatal(err)
	}
	a.SetTunnel(n.tunnel)
	a.SetListRoots(n.roots)
	c := mustGet(t, a, id)
	return a, c
}

const testURL = "https://lists.example.org/blocked.txt"

func TestListsUpdate(t *testing.T) {
	n := newListNet(t)
	a, c := enrolledAccess(t, n)
	now := time.Now().UTC()
	a.now = func() time.Time { return now }
	n.set("lists.example.org/blocked.txt", "# a list\nblocked-site.org\nwww.blocked-site.org\n2.56.10.0/24\n")
	n.set("community.antifilter.download/list/domains.lst", "rutracker.org\n")
	n.set("community.antifilter.download/list/community.lst", "2.56.20.0/24\n")
	n.set("raw.githubusercontent.com/1andrevich/Re-filter-lists/main/community.lst", "instagram.com\n")
	urlList := routing.List{ID: "u", Name: "Blocked", URL: testURL, Action: profile.ActionProxy, Enabled: true}
	preset := routing.List{ID: presets.RuBlocked, Preset: presets.RuBlocked, Action: profile.ActionProxy, Enabled: true}
	off := routing.List{ID: presets.RuDirect, Preset: presets.RuDirect, Action: profile.ActionDirect}
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeOnly, Lists: []routing.List{urlList, preset, off}}); err != nil {
		t.Fatal(err)
	}

	// Before any download: the preset works from its snapshot, the list
	// by URL waits for its first download.
	comp, _ := c.CompiledRouting(nil)
	if comp.Lists[0].Code != routing.ListNotLoaded || !comp.Lists[1].Active || comp.Lists[1].Domains < 300 {
		t.Fatalf("before: %+v", comp.Lists)
	}
	if info := a.ListInfo(c, preset); !info.Snapshot || info.UpdatedAt.IsZero() || !a.Due(c, urlList) {
		t.Fatalf("before: %+v", info)
	}

	res, err := a.UpdateLists(context.Background(), c, UpdateOptions{All: true})
	if err != nil || len(res) != 2 || !res[0].Updated || !res[1].Updated || res[0].Failure != nil {
		t.Fatalf("update: %+v %v", res, err)
	}
	comp, _ = c.CompiledRouting(nil)
	if !comp.Lists[0].Active || comp.Lists[0].Domains != 1 || comp.Lists[0].CIDRs != 1 {
		t.Fatalf("url list after: %+v", comp.Lists[0]) // www.blocked-site.org is covered
	}
	if comp.Lists[1].Domains != 2 || comp.Lists[1].CIDRs != 1 {
		t.Fatalf("preset after: %+v", comp.Lists[1])
	}
	if info := a.ListInfo(c, preset); info.Snapshot || !info.UpdatedAt.Equal(now) || info.Stale || a.Due(c, preset) {
		t.Fatalf("preset info: %+v", info)
	}
	if r, _ := comp.Check("rutracker.org"); r.Preset != presets.RuBlocked || r.Action != profile.ActionProxy {
		t.Fatalf("check: %+v", r)
	}

	// Not modified: the copy is confirmed, nothing changes.
	now = now.Add(25 * time.Hour)
	if !a.Due(c, urlList) {
		t.Fatal("not due after 25 h")
	}
	res, _ = a.UpdateLists(context.Background(), c, UpdateOptions{})
	if len(res) != 2 || res[0].Updated || res[0].Failure != nil {
		t.Fatalf("not modified: %+v", res)
	}
	if info := a.ListInfo(c, urlList); !info.UpdatedAt.Equal(now) {
		t.Fatalf("checked at %v", info.UpdatedAt)
	}
	// One source of a preset changes: the preset is taken again in full.
	n.set("community.antifilter.download/list/domains.lst", "rutracker.org\nnnmclub.to\n")
	res, _ = a.UpdateLists(context.Background(), c, UpdateOptions{All: true, IDs: []string{presets.RuBlocked}})
	if len(res) != 1 || !res[0].Updated {
		t.Fatalf("changed source: %+v", res)
	}
	if cont, _ := c.Content(preset); len(cont.Domains) != 3 || len(cont.CIDRs) != 1 {
		t.Fatalf("preset content %+v", cont)
	}

	// The source fails: the copy stays and the failure is recorded.
	n.mu.Lock()
	n.status = http.StatusInternalServerError
	n.mu.Unlock()
	now = now.Add(26 * time.Hour)
	res, _ = a.UpdateLists(context.Background(), c, UpdateOptions{})
	if len(res) != 2 || res[0].Failure == nil || res[0].Failure.Code != "fetch_failed" || strings.Contains(res[0].Failure.Message, "example.org") {
		t.Fatalf("failed source: %+v", res)
	}
	comp, _ = c.CompiledRouting(nil)
	if !comp.Lists[0].Active || !comp.Lists[1].Active {
		t.Fatalf("after a failure: %+v", comp.Lists)
	}
	if a.Due(c, urlList) {
		t.Fatal("due again within an hour of a failure")
	}
	if info := a.ListInfo(c, urlList); info.Failure == nil || info.Stale {
		t.Fatalf("info after a failure: %+v", info)
	}
	// The node does not answer: no download at all, and the reason.
	n.mu.Lock()
	n.status = http.StatusOK
	n.mu.Unlock()
	n.down.Store(true)
	before := n.conns.Load()
	now = now.Add(2 * time.Hour)
	res, _ = a.UpdateLists(context.Background(), c, UpdateOptions{All: true})
	if len(res) != 2 || res[0].Failure == nil || res[0].Failure.Code != CodeNoTunnel || res[1].Failure.Code != CodeNoTunnel {
		t.Fatalf("node down: %+v", res)
	}
	if n.conns.Load() != before {
		t.Fatal("the sources were reached without the tunnel")
	}
	n.down.Store(false)
	// Two weeks without an update: stale, still applied.
	now = now.Add(15 * 24 * time.Hour)
	if info := a.ListInfo(c, urlList); !info.Stale {
		t.Fatalf("not stale: %+v", info)
	}
	comp, _ = c.CompiledRouting(nil)
	if !comp.Lists[0].Active {
		t.Fatal("a stale list stopped applying")
	}

	// Every connection went through the tunnel, by name.
	n.mu.Lock()
	for _, d := range n.dials {
		if d != clientapi.ServiceAddr && !strings.HasSuffix(d, ":443") {
			t.Errorf("dialled %q", d)
		}
		if host, _, _ := net.SplitHostPort(d); net.ParseIP(host) != nil {
			t.Errorf("dialled an address: %q", d)
		}
	}
	n.mu.Unlock()

	// A list no access refers to any more is deleted with its copy.
	files := func() int { e, _ := os.ReadDir(filepath.Join(a.dir, ListsDir)); return len(e) }
	if files() != 2 {
		t.Fatalf("%d cached files", files())
	}
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeOnly, Lists: []routing.List{preset}}); err != nil {
		t.Fatal(err)
	}
	a.PruneLists()
	if files() != 1 {
		t.Fatalf("%d cached files after the list was removed", files())
	}
}

// A list over a limit is not applied at all, with the limit; a source
// that is not a list keeps the old copy.
func TestListsLimits(t *testing.T) {
	n := newListNet(t)
	a, c := enrolledAccess(t, n)
	var big strings.Builder
	for i := range profile.MaxCIDRs + 1 {
		fmt.Fprintf(&big, "11.%d.%d.0/24\n", i>>8, i&255)
	}
	n.set("lists.example.org/blocked.txt", big.String())
	l := routing.List{ID: "u", URL: testURL, Format: routing.FormatCIDRs, Action: profile.ActionProxy, Enabled: true}
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeOnly, Lists: []routing.List{l}}); err != nil {
		t.Fatal(err)
	}
	res, _ := a.UpdateLists(context.Background(), c, UpdateOptions{})
	if len(res) != 1 || res[0].Failure == nil || res[0].Failure.Code != "limit_exceeded" || res[0].Failure.Limit == nil ||
		res[0].Failure.Limit.What != profile.LimitCIDRs || res[0].Failure.Limit.Value != profile.MaxCIDRs+1 {
		t.Fatalf("over the limit: %+v", res)
	}
	comp, _ := c.CompiledRouting(nil)
	if st := comp.Lists[0]; st.Active || st.Code != routing.ListLimitExceeded || st.Limit == nil || st.Limit.Max != profile.MaxCIDRs {
		t.Fatalf("compiled: %+v", st)
	}
	n.set("lists.example.org/blocked.txt", "2.56.10.0/24\n")
	a.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if res, _ := a.UpdateLists(context.Background(), c, UpdateOptions{}); len(res) != 1 || res[0].Failure != nil {
		t.Fatalf("fixed: %+v", res)
	}
	n.set("lists.example.org/blocked.txt", "<html><body>Not a list, sorry</body></html>\n<p>at all</p>\n")
	res, _ = a.UpdateLists(context.Background(), c, UpdateOptions{All: true})
	if len(res) != 1 || res[0].Failure == nil || res[0].Failure.Code != "list_invalid" {
		t.Fatalf("not a list: %+v", res)
	}
	if cont, err := c.Content(l); err != nil || len(cont.CIDRs) != 1 {
		t.Fatalf("the old copy: %+v %v", cont, err)
	}
}

// Downloads never leave past the tunnel: without a tunnel to a node
// nothing is fetched, although the sources are up.
func TestListsOnlyThroughTunnel(t *testing.T) {
	n := newListNet(t)
	a, c := enrolledAccess(t, n)
	a.SetTunnel(func(string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
		return nil, nil, errors.New("engine did not start")
	})
	n.set("lists.example.org/blocked.txt", "blocked-site.org\n")
	l := routing.List{ID: "u", URL: testURL, Action: profile.ActionProxy, Enabled: true}
	ru := routing.List{ID: presets.RuBlockedFull, Preset: presets.RuBlockedFull, Action: profile.ActionProxy, Enabled: true}
	if err := c.SetRouting(&routing.Settings{Mode: routing.ModeOnly, Lists: []routing.List{l, ru}}); err != nil {
		t.Fatal(err)
	}
	res, err := a.UpdateLists(context.Background(), c, UpdateOptions{})
	if err != nil || len(res) != 2 || res[0].Failure == nil || res[0].Failure.Code != CodeNoTunnel || res[1].Failure.Code != CodeNoTunnel {
		t.Fatalf("no tunnel: %+v %v", res, err)
	}
	if n.conns.Load() != 0 {
		t.Fatalf("the sources got %d connections", n.conns.Load())
	}
	comp, _ := c.CompiledRouting(nil)
	if comp.Lists[0].Code != routing.ListNotLoaded || comp.Lists[1].Code != routing.ListNotLoaded {
		t.Fatalf("compiled: %+v", comp.Lists)
	}
}
