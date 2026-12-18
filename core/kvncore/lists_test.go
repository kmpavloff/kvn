package kvncore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/core/client"
	"kvn/core/routing"
	"kvn/core/routing/presets"
)

// listSources is a TLS server for the presets' hosts and a test host,
// with a CA of its own; the fake node's way out leads to it.
type listSources struct {
	srv   *httptest.Server
	roots *x509.CertPool
	mu    sync.Mutex
	files map[string]string
	hits  int
}

func newListSources(t *testing.T) *listSources {
	hosts := []string{"lists.example.org"}
	for _, p := range presets.All() {
		for _, s := range p.Sources {
			for _, u := range s.URLs {
				h := strings.TrimPrefix(u, "https://")
				hosts = append(hosts, h[:strings.IndexByte(h, '/')])
			}
		}
	}
	roots, cert := testCertificate(hosts...)
	s := &listSources{files: map[string]string{}, roots: roots}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		body, ok := s.files[r.Host+r.URL.Path]
		s.hits++
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

// testCertificate makes a CA and a server certificate for hosts.
func testCertificate(hosts ...string) (*x509.CertPool, tls.Certificate) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kvn test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return roots, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: nil}
}

func (s *listSources) set(hostPath, body string) {
	s.mu.Lock()
	s.files[hostPath] = body
	s.mu.Unlock()
}

func (s *listSources) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, s.srv.Listener.Addr().String())
}

type listJSON struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Action       string `json:"action"`
	Enabled      bool   `json:"enabled"`
	Source       string `json:"source"`
	Preset       string `json:"preset"`
	URL          string `json:"url"`
	Domains      int    `json:"domains"`
	CIDRs        int    `json:"cidrs"`
	Active       bool   `json:"active"`
	Error        string `json:"error"`
	ErrorMessage string `json:"error_message"`
	Limit        *struct {
		What       string
		Value, Max int
	} `json:"limit"`
	UpdatedAt   *time.Time `json:"updated_at"`
	Snapshot    bool       `json:"snapshot"`
	Stale       bool       `json:"stale"`
	Loading     bool       `json:"loading"`
	UpdateError *struct {
		Code string `json:"code"`
	} `json:"update_error"`
}

type routingWithLists struct {
	ID     string `json:"id"`
	Device struct {
		Lists []listJSON `json:"lists"`
	} `json:"device"`
	Presets []struct {
		ID         string     `json:"id"`
		Action     string     `json:"action"`
		Heavy      bool       `json:"heavy"`
		SnapshotAt *time.Time `json:"snapshot_at"`
		Domains    int        `json:"domains"`
	} `json:"presets"`
	Actions struct{ Proxy, Direct bool } `json:"actions"`
	Summary struct {
		Presets   []string `json:"presets"`
		ListHosts []string `json:"list_hosts"`
	} `json:"summary"`
}

// Presets and lists by URL through routing.set, routing.get, the first
// download in the background, routing.update and routing.check.
func TestRoutingPresetsAndURLs(t *testing.T) {
	n := newNetwork(t, "fam", "vps.fam.example")
	_, link := n.invite("phone")
	src := newListSources(t)
	n.node.Internet = src.dial
	b := openCore(t, filepath.Join(t.TempDir(), "phone"), newKey(), n.node, "")
	b.accesses.SetListRoots(src.roots)
	b.must("profile.accept", map[string]any{"link": link}, nil)

	var cat struct {
		Presets []struct{ ID string } `json:"presets"`
		Notice  string                `json:"notice"`
	}
	b.must("routing.presets", nil, &cat)
	if len(cat.Presets) != 4 || !strings.Contains(cat.Notice, "MIT License") {
		t.Fatalf("catalogue: %+v", cat.Presets)
	}

	src.set("lists.example.org/my.txt", "my-blocked-site.org\napi.kvn.invalid\nrouter.lan\n1.1.1.1\n10.0.0.0/8\n")
	src.set("raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst", "rutracker.org\nblocked-site.org\n")
	src.set("antifilter.download/list/allyouneed.lst", "2.56.20.0/24\n")

	// Errors first: nothing is saved.
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"url": "http://lists.example.org/x", "action": "proxy", "enabled": true}}}, CodeURLRefused)
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"url": "https://192.168.1.1/x", "action": "proxy", "enabled": true}}}, CodeURLRefused)
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"preset": "geosite-ru", "enabled": true}}}, "bad_request")
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"preset": "ru-direct", "action": "proxy", "enabled": true}}}, "bad_request")
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"preset": "ru-direct", "url": "https://lists.example.org/x", "enabled": true}}}, "bad_request")
	b.fails("routing.set", map[string]any{"lists": []map[string]any{{"id": "x", "preset": "ru-direct", "enabled": true}}}, "bad_request")
	// A limit error names the limit.
	many := make([]map[string]string, 1001)
	for i := range many {
		many[i] = map[string]string{"entry": "d" + strconv.Itoa(i) + ".example.com", "action": "direct"}
	}
	_, resp := b.call("routing.set", map[string]any{"rules": many})
	var lim struct {
		Error struct {
			Code  string `json:"code"`
			Limit *struct {
				What       string
				Value, Max int
			} `json:"limit"`
		} `json:"error"`
	}
	json.Unmarshal([]byte(resp), &lim)
	if lim.Error.Code != CodeLimitExceeded || lim.Error.Limit == nil || lim.Error.Limit.What != "rules" ||
		lim.Error.Limit.Value != 1001 || lim.Error.Limit.Max != 1000 {
		t.Fatalf("limit: %s", resp)
	}

	b.rec.clear()
	var r routingWithLists
	b.must("routing.set", map[string]any{"mode": "except", "lists": []map[string]any{
		{"preset": "ru-direct", "enabled": true},
		{"preset": "ru-blocked-full", "enabled": true},
		{"id": "my", "url": "https://lists.example.org/my.txt", "action": "proxy", "enabled": true},
	}}, &r)
	ids := []string{}
	for _, l := range r.Device.Lists {
		ids = append(ids, l.ID)
	}
	// The device's own lists first, then the presets in the catalogue's
	// order (blocked before direct).
	if strings.Join(ids, ",") != "my,ru-blocked-full,ru-direct" {
		t.Fatalf("order %v", ids)
	}
	direct := r.Device.Lists[2]
	if !direct.Active || !direct.Snapshot || direct.UpdatedAt == nil || direct.Domains < 300 || direct.Action != "direct" || direct.Source != "preset" {
		t.Fatalf("ru-direct from the snapshot: %+v", direct)
	}
	if l := r.Device.Lists[0]; l.Active || l.Error != "not_loaded" || !l.Loading || l.Name != "lists.example.org" || l.Source != "url" {
		t.Fatalf("list by URL before its download: %+v", l)
	}
	if len(r.Presets) != 4 || r.Presets[2].SnapshotAt == nil || r.Presets[3].SnapshotAt != nil || !r.Presets[1].Heavy || r.Presets[1].SnapshotAt != nil {
		t.Fatalf("catalogue in routing.get: %+v", r.Presets)
	}
	if strings.Join(r.Summary.Presets, ",") != "ru-blocked-full,ru-direct" || strings.Join(r.Summary.ListHosts, ",") != "lists.example.org" {
		t.Fatalf("summary: %+v", r.Summary)
	}

	// The lists without content are downloaded at once, in the background.
	e := b.rec.wait(10*time.Second, func(e event) bool { return e.Type == "routing.updated" })
	if !strings.Contains(string(e.Data), `"updated":true`) || strings.Contains(string(e.Data), "lists.example.org") {
		t.Fatalf("routing.updated: %s", e.Data)
	}
	r = routingWithLists{}
	b.must("routing.get", nil, &r)
	// Special names and private networks of the download are gone (the
	// public resolver stays in a "through the VPN" list).
	if l := r.Device.Lists[0]; !l.Active || l.Error != "" || l.Domains != 1 || l.CIDRs != 1 || l.UpdatedAt == nil || l.Loading {
		t.Fatalf("list by URL after: %+v", l)
	}
	if l := r.Device.Lists[1]; !l.Active || l.Domains != 2 || l.CIDRs != 1 || l.Snapshot {
		t.Fatalf("ru-blocked-full after: %+v", l)
	}
	if !r.Actions.Proxy || !r.Actions.Direct {
		t.Fatalf("actions %+v", r.Actions)
	}
	var cr struct {
		Action, Via, List, Preset string
	}
	b.must("routing.check", map[string]any{"query": "rutracker.org"}, &cr)
	if cr.Action != "proxy" || cr.Via != "device_list" || cr.Preset != "ru-blocked-full" {
		t.Fatalf("check: %+v", cr)
	}
	b.must("routing.check", map[string]any{"query": "api.kvn.invalid"}, &cr)
	if cr.Via != "default" {
		t.Fatalf("our service name is in a list: %+v", cr)
	}
	b.must("routing.check", map[string]any{"query": "sberbank.ru"}, &cr)
	if cr.Action != "direct" || cr.Preset != "ru-direct" {
		t.Fatalf("check ru: %+v", cr)
	}
	// A blocked site in .ru goes through the VPN: the blocked list is
	// before ru-direct.
	src.set("raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst", "rutracker.org\nblocked.ru\n")

	// routing.update: the operation with its progress and results.
	b.rec.clear()
	op, end := b.runOp("routing.update", map[string]any{"force": true}, 30*time.Second)
	o := decodeEnd(t, end)
	if o.Error != nil {
		t.Fatalf("routing.update: %+v", o.Error)
	}
	var res struct {
		ID    string `json:"id"`
		Lists []struct {
			ID      string `json:"id"`
			Updated bool   `json:"updated"`
			Error   *struct{ Code string }
		} `json:"lists"`
	}
	json.Unmarshal(o.Result, &res)
	if res.ID != r.ID || len(res.Lists) != 3 || !res.Lists[1].Updated || res.Lists[0].Updated {
		t.Fatalf("routing.update result: %s", o.Result)
	}
	sawDownload := false
	for _, e := range opEvents(b.rec.all(), op) {
		if strings.Contains(e.Raw, `"download"`) {
			sawDownload = true
		}
		if strings.Contains(e.Raw, "lists.example.org") {
			t.Fatalf("an event names the URL: %s", e.Raw)
		}
	}
	if !sawDownload {
		t.Fatal("no download progress")
	}
	b.must("routing.check", map[string]any{"query": "www.blocked.ru"}, &cr)
	if cr.Action != "proxy" || cr.Preset != "ru-blocked-full" {
		t.Fatalf("blocked .ru: %+v", cr)
	}

	// The schedule: nothing while neither the VPN nor the UI is on.
	src.mu.Lock()
	hits := src.hits
	src.mu.Unlock()
	cl, _, _ := b.accesses.Active()
	b.accesses.UpdateLists(context.Background(), cl, client.UpdateOptions{All: true})
	src.mu.Lock()
	if src.hits == hits {
		t.Fatal("UpdateLists did not download")
	}
	hits = src.hits
	src.mu.Unlock()
	// A list that is due (never downloaded), enabled without routing.set.
	src.set("lists.example.org/new.txt", "new-site.org\n")
	s, _ := cl.Routing()
	s.Lists = append(s.Lists, routing.List{ID: "new", URL: "https://lists.example.org/new.txt", Action: "proxy", Enabled: true})
	if err := cl.SetRouting(s); err != nil {
		t.Fatal(err)
	}
	b.scheduledUpdate(context.Background())
	src.mu.Lock()
	if src.hits != hits {
		t.Fatal("a scheduled update in the background without the VPN")
	}
	src.mu.Unlock()
	// The UI is visible: the due list is downloaded, the others are not.
	b.must("vpn.monitor", map[string]any{"foreground": true}, nil)
	b.scheduledUpdate(context.Background())
	src.mu.Lock()
	got := src.hits - hits
	src.mu.Unlock()
	if got != 1 {
		t.Fatalf("scheduled update in the foreground: %d downloads", got)
	}
	b.must("routing.get", nil, &r)
	if l := r.Device.Lists[1]; l.ID != "new" && r.Device.Lists[len(r.Device.Lists)-1].Active != true {
		t.Fatalf("after the schedule: %+v", r.Device.Lists)
	}
}
