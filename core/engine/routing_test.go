//go:build darwin

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"kvn/core/internal/xraytest"
	"kvn/core/profile"
)

// tunDevice is a TUN for the engine without root (as in
// TestTunModeFromFD): one end of a datagram socketpair with utun framing,
// the other end a userspace TCP/IP stack standing in for the device's
// apps, whose DNS server is 172.19.0.2.
type tunDevice struct {
	fd   int
	tnet *netstack.Net
}

const tunDNS = "172.19.0.2"

func newTunDevice(t *testing.T, mtu int) *tunDevice {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20)
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	}
	device := os.NewFile(uintptr(fds[0]), "device-side")
	t.Cleanup(func() { device.Close(); syscall.Close(fds[1]) })
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.19.0.1")}, []netip.Addr{netip.MustParseAddr(tunDNS)}, mtu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	go func() {
		bufs := [][]byte{make([]byte, mtu+64)}
		sizes := []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 4)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				b := bufs[i][:4+sizes[i]]
				b[0], b[1], b[2], b[3] = 0, 0, 0, syscall.AF_INET
				if b[4]>>4 == 6 {
					b[3] = syscall.AF_INET6
				}
				if _, err := device.Write(b); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, mtu+64)
		for {
			n, err := device.Read(buf)
			if err != nil {
				return
			}
			if n > 4 {
				dev.Write([][]byte{buf[:n]}, 4)
			}
		}
	}()
	return &tunDevice{fd: fds[1], tnet: tnet}
}

// directAddr is where the direct targets are: an address of a
// documentation range that only the engine's direct outbound reaches (the
// test's system dialer takes it to loopback, see mapDirect). A userspace
// stack does not send packets to 127.0.0.0/8 out of its interface, so the
// targets cannot simply be on loopback.
const directAddr = "192.0.2.10"

// mapDirect makes xray's system dialer (the direct outbound's, and the
// test node's: it never dials directAddr, it redirects everything) take
// connections to directAddr to the same port on loopback.
func mapDirect(t *testing.T) {
	internet.UseAlternativeSystemDialer(mappedDialer{})
	t.Cleanup(func() { internet.UseAlternativeSystemDialer(nil) })
}

type mappedDialer struct{}

func (mappedDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Address.Family().IsIP() && dest.Address.IP().String() == directAddr {
		dest.Address = xnet.LocalHostIP
	}
	return (&internet.DefaultSystemDialer{}).Dial(ctx, src, dest, sockopt)
}

func (mappedDialer) DestIpAddress() net.IP { return nil }

// localDNS is the "local network's resolver": UDP, answers every A query
// with directAddr and counts queries.
type localDNS struct {
	addr    string
	queries atomic.Int64
}

func startLocalDNS(t *testing.T) *localDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	d := &localDNS{addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			d.queries.Add(1)
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: netip.MustParseAddr(directAddr).As4()})
			}
			out, _ := b.Finish()
			pc.WriteTo(out, from)
		}
	}()
	return d
}

// directTarget is reachable only directly (at directAddr, which only the
// direct outbound reaches; the test node redirects every proxied
// connection to its own HTTP server): an HTTP server whose answers say who
// answered, and a raw TCP server that says "direct".
type directTarget struct {
	httpPort, rawPort string
	requests          atomic.Int64
}

func startDirectTarget(t *testing.T) *directTarget {
	t.Helper()
	d := &directTarget{}
	hl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.requests.Add(1)
		w.Header().Set("X-Target", "direct")
		w.Write([]byte(strings.Repeat("d", 1<<20)))
	})}
	go hs.Serve(hl)
	t.Cleanup(func() { hs.Close() })
	rl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rl.Close() })
	go func() {
		for {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("direct\n"))
			c.Close()
		}
	}()
	_, d.httpPort, _ = net.SplitHostPort(hl.Addr().String())
	_, d.rawPort, _ = net.SplitHostPort(rl.Addr().String())
	return d
}

// counters is a snapshot of everything that tells the ways apart.
type counters struct {
	tunnelDNS, localDNS int64 // queries at the tunnel and the local resolver
	node, direct        int64 // requests at the node's HTTP server and the direct target
	st                  Stats
}

// TestSplitRoutingThroughXray runs split routing through the real xray in
// TUN mode with two resolvers and two targets (docs/M5.md, 14): a name a
// direct rule matches is resolved by the local resolver and its connection
// goes out direct (direct counters grow, the tunnel's do not); any other
// name is resolved through the tunnel and goes through the proxy; the
// reverse with direct as the default; a proxy exception before a direct
// list wins for DNS and for the connection, and its name does not reach
// the local resolver even when the tunnel resolver fails; a connection by
// address without a name follows the CIDR rules; DNS over TLS to the TUN
// DNS address is refused.
//
// The local resolver is reached at addresses the platform passes
// (direct_dns, the macOS path). The system resolver path ("localhost",
// Android) is covered by TestSplitRoutingSystemResolver only as far as a
// test can go without changing the machine's DNS.
//
// The local resolver itself listens on loopback: the engine reaches it
// through its own direct outbound, not through the TUN.
func TestSplitRoutingThroughXray(t *testing.T) {
	mapDirect(t)
	srv := xraytest.Start(t)
	local := startLocalDNS(t)
	target := startDirectTarget(t)
	tun := newTunDevice(t, 1500)

	newProfile := func(r profile.Routing) string {
		p, err := profile.FromLinks(srv.Link)
		if err != nil {
			t.Fatal(err)
		}
		p.DNS.Servers = []string{"tcp://" + srv.DNSAddr} // the tunnel resolver
		p.Routing = r
		b, _ := p.JSON()
		return string(b)
	}
	opts := &Options{Mode: ModeTUN, TunFd: int32(tun.fd), MTU: 1500, TunDNS: tunDNS, DirectDNS: local.addr}
	if os.Getenv("KVN_TEST_DEBUG") != "" {
		opts.LogLevel, opts.LogDestinations = LogDebug, true
	}
	e := New(nil)
	snap := func() counters {
		return counters{tunnelDNS: int64(srv.DNSQueries()), localDNS: local.queries.Load(), node: srv.Requests(), direct: target.requests.Load(), st: *e.Stats()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	resolve := func(name string) ([]string, error) {
		return tun.tnet.LookupContextHost(ctx, name)
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: tun.tnet.DialContext, DisableKeepAlives: true}, Timeout: 60 * time.Second}
	// get downloads from name:port of the direct target's HTTP server and
	// says who answered ("direct" or "node").
	get := func(name string) string {
		t.Helper()
		resp, err := hc.Get("http://" + net.JoinHostPort(name, target.httpPort) + "/bytes?n=1048576")
		if err != nil {
			t.Fatalf("GET %s: %v", name, err)
		}
		defer resp.Body.Close()
		n, _ := io.Copy(io.Discard, resp.Body)
		if n != 1<<20 {
			t.Fatalf("GET %s: %d bytes", name, n)
		}
		if resp.Header.Get("X-Target") == "direct" {
			return "direct"
		}
		return "node"
	}
	// raw connects by address to the raw port and says who answered.
	raw := func(ip string) string {
		t.Helper()
		c, err := tun.tnet.DialContext(ctx, "tcp", net.JoinHostPort(ip, target.rawPort))
		if err != nil {
			t.Fatalf("dial %s: %v", ip, err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		c.Write([]byte("PING\r\n\r\n"))
		b, _ := io.ReadAll(c)
		switch {
		case string(b) == "direct\n":
			return "direct"
		case strings.HasPrefix(string(b), "HTTP/1.1 400"):
			return "node" // the node redirected it to its HTTP server
		}
		t.Fatalf("raw %s: answer %q", ip, b)
		return ""
	}
	// way checks one name: which resolver answered, which address it gave,
	// and which way the download went, with the counters of the other way
	// unchanged.
	way := func(name, want string) {
		t.Helper()
		before := snap()
		addrs, err := resolve(name)
		if err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
		mid := snap()
		wantAddr := map[string]string{"direct": directAddr, "node": xraytest.FakeIP.String()}[want]
		if len(addrs) == 0 || addrs[0] != wantAddr {
			t.Fatalf("%s resolved to %v, want %s", name, addrs, wantAddr)
		}
		got := get(name)
		after := snap()
		if got != want {
			t.Fatalf("%s went to %s, want %s", name, got, want)
		}
		d := func(a, b int64) int64 { return b - a }
		switch want {
		case "direct":
			if d(before.localDNS, mid.localDNS) == 0 || d(before.tunnelDNS, mid.tunnelDNS) != 0 {
				t.Fatalf("%s: DNS local +%d, tunnel +%d", name, d(before.localDNS, mid.localDNS), d(before.tunnelDNS, mid.tunnelDNS))
			}
			if d(mid.st.DirectDownlink, after.st.DirectDownlink) < 1<<20 || d(mid.st.Downlink, after.st.Downlink) != 0 ||
				d(mid.st.Uplink, after.st.Uplink) != 0 || d(before.node, after.node) != 0 || d(before.direct, after.direct) != 1 {
				t.Fatalf("%s: counters %+v -> %+v", name, mid, after)
			}
		case "node":
			if d(before.tunnelDNS, mid.tunnelDNS) == 0 || d(before.localDNS, mid.localDNS) != 0 {
				t.Fatalf("%s: DNS tunnel +%d, local +%d", name, d(before.tunnelDNS, mid.tunnelDNS), d(before.localDNS, mid.localDNS))
			}
			if d(mid.st.Downlink, after.st.Downlink) < 1<<20 || d(mid.st.DirectDownlink, after.st.DirectDownlink) != 0 ||
				d(before.node, after.node) != 1 || d(before.direct, after.direct) != 0 {
				t.Fatalf("%s: counters %+v -> %+v", name, mid, after)
			}
		}
		t.Logf("%s: resolved %v, went %s", name, addrs, got)
	}

	// "Everything except": a user exception through the VPN before a
	// direct list, a direct network.
	except := profile.Routing{Rules: []profile.Rule{
		{Action: profile.ActionProxy, Domains: []string{"full:exception.example.ru", "full:servfail.example.ru"}},
		{Action: profile.ActionDirect, Domains: []string{"domain:example.ru"}, CIDRs: []string{directAddr + "/32"}},
	}}
	if err := e.Start(newProfile(except), opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	way("www.example.ru", "direct")
	way("other.example.com", "node")
	way("exception.example.ru", "node")
	// Names of the local network (router.lan) are asked of the local
	// resolver first, as xray's own "localhost" server does on Android.
	before0 := snap()
	if addrs, err := resolve("router.lan"); err != nil || len(addrs) == 0 || addrs[0] != directAddr {
		t.Fatalf("router.lan: %v %v", addrs, err)
	}
	if after := snap(); after.localDNS == before0.localDNS || after.tunnelDNS != before0.tunnelDNS {
		t.Fatalf("router.lan: local +%d, tunnel +%d", after.localDNS-before0.localDNS, after.tunnelDNS-before0.tunnelDNS)
	}
	// The exception's name never reaches the local resolver, not even when
	// the tunnel resolver fails.
	before := snap()
	if addrs, err := resolve("servfail.example.ru"); err == nil {
		t.Fatalf("servfail name resolved to %v", addrs)
	}
	if after := snap(); after.localDNS != before.localDNS || after.tunnelDNS == before.tunnelDNS {
		t.Fatalf("failed exception: local +%d, tunnel +%d", after.localDNS-before.localDNS, after.tunnelDNS-before.tunnelDNS)
	}
	// By address, without a name: the CIDR rule, else the default.
	if got := raw(directAddr); got != "direct" {
		t.Fatalf("%s by address went %s", directAddr, got)
	}
	if got := raw("203.0.113.9"); got != "node" {
		t.Fatalf("203.0.113.9 by address went %s", got)
	}
	// DNS over TLS to the TUN DNS address is refused at once (it is a
	// private address: without the rule it would go direct and time out).
	before = snap()
	if c, err := tun.tnet.DialContext(ctx, "tcp", net.JoinHostPort(tunDNS, "853")); err == nil {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		start := time.Now()
		_, rerr := c.Read(make([]byte, 1))
		c.Close()
		if rerr == nil || errors.Is(rerr, os.ErrDeadlineExceeded) || time.Since(start) > 5*time.Second {
			t.Fatalf("DoT to the TUN DNS address: %v after %s", rerr, time.Since(start))
		}
	}
	if after := snap(); after.node != before.node || after.st.Uplink != before.st.Uplink || after.st.DirectUplink != before.st.DirectUplink {
		t.Fatalf("DoT reached the node: %+v -> %+v", before, after)
	}

	// "Only the selected": the engine restarts in the same TUN with direct
	// as the default.
	e.Stop()
	only := profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{
		{Action: profile.ActionProxy, Domains: []string{"domain:blocked.example.org"}, CIDRs: []string{"198.51.100.0/24"}},
	}}
	if err := e.Start(newProfile(only), opts); err != nil {
		t.Fatal(err)
	}
	way("site.example.net", "direct")
	way("www.blocked.example.org", "node")
	if got := raw("198.51.100.7"); got != "node" {
		t.Fatalf("198.51.100.7 by address went %s", got)
	}
	if got := raw(directAddr); got != "direct" {
		t.Fatalf("%s by address went %s", directAddr, got)
	}

	// No local resolver known (the macOS extension could not read one):
	// a name that goes direct is resolved by the tunnel resolver, the
	// local one is never asked; connections by address still go direct.
	e.Stop()
	noLocal := *opts
	noLocal.DirectDNS = DirectDNSTunnel
	if err := e.Start(newProfile(only), &noLocal); err != nil {
		t.Fatal(err)
	}
	before = snap()
	if addrs, err := resolve("site.example.net"); err != nil || len(addrs) == 0 || addrs[0] != xraytest.FakeIP.String() {
		t.Fatalf("site.example.net without a local resolver: %v %v", addrs, err)
	}
	if after := snap(); after.localDNS != before.localDNS || after.tunnelDNS == before.tunnelDNS {
		t.Fatalf("without a local resolver: local +%d, tunnel +%d", after.localDNS-before.localDNS, after.tunnelDNS-before.tunnelDNS)
	}
	if got := raw(directAddr); got != "direct" {
		t.Fatalf("%s by address went %s without a local resolver", directAddr, got)
	}
}

// TestSplitRoutingSystemResolver covers the system resolver path of the
// local resolver ("localhost" in xray: Go's resolver in the engine's
// process; Android, where no direct_dns is passed) as far as a test can
// without changing the machine's DNS: the config uses it for names that go
// direct, and a name the system resolver answers from the hosts file
// ("localhost") is answered by it and not by the tunnel resolver. That an
// arbitrary name is resolved by the platform's resolver outside the VPN
// is not covered here (it needs a real network: Android emulator, M5.1).
func TestSplitRoutingSystemResolver(t *testing.T) {
	srv := xraytest.Start(t)
	tun := newTunDevice(t, 1500)
	p, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	p.DNS.Servers = []string{"tcp://" + srv.DNSAddr}
	p.Routing = profile.Routing{Default: profile.ActionDirect, Rules: []profile.Rule{{Action: profile.ActionProxy, Domains: []string{"domain:blocked.example.org"}}}}
	pj, _ := p.JSON()
	opts := &Options{Mode: ModeTUN, TunFd: int32(tun.fd), MTU: 1500}
	cfg, err := XrayConfig(string(pj), opts)
	if err != nil || !strings.Contains(cfg, `"address": "localhost"`) {
		t.Fatalf("config without the system resolver: %v\n%s", err, cfg)
	}
	e := New(nil)
	if err := e.Start(string(pj), opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	before := srv.DNSQueries()
	addrs, err := tun.tnet.LookupContextHost(ctx, "localhost")
	if err != nil {
		t.Fatalf("resolve localhost: %v", err)
	}
	if fmt.Sprint(addrs) != "[127.0.0.1 ::1]" && fmt.Sprint(addrs) != "[127.0.0.1]" && fmt.Sprint(addrs) != "[::1 127.0.0.1]" {
		t.Fatalf("localhost resolved to %v", addrs)
	}
	if srv.DNSQueries() != before {
		t.Fatal("the tunnel resolver was asked for a name that goes direct")
	}
	// A name of the proxy rule still goes to the tunnel resolver.
	if addrs, err := tun.tnet.LookupContextHost(ctx, "www.blocked.example.org"); err != nil || addrs[0] != xraytest.FakeIP.String() {
		t.Fatalf("proxy name: %v %v", addrs, err)
	}
}

// A short tunnel (a candidate check, a call through a temporary tunnel)
// to another server, started and stopped while the VPN runs, does not take
// over the VPN's dialer: xray keeps the last instance's outbound manager
// in a package variable, and the TUN's DNS outbound forwards queries other
// than A/AAAA through the proxy by it ("dialerProxy"). Left to xray, they
// went through the closed short tunnel's outbound, to its server.
func TestShortTunnelKeepsVPNDialer(t *testing.T) {
	srv, other := xraytest.Start(t), xraytest.Start(t)
	tun := newTunDevice(t, 1500)
	profileOf := func(link string) string {
		p, err := profile.FromLinks(link)
		if err != nil {
			t.Fatal(err)
		}
		p.DNS.Servers = []string{"tcp://" + srv.DNSAddr}
		b, _ := p.JSON()
		return string(b)
	}
	e := New(nil)
	if err := e.Start(profileOf(srv.Link), &Options{Mode: ModeTUN, TunFd: int32(tun.fd), MTU: 1500}); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dnsAddr := netip.AddrPortFrom(netip.MustParseAddr(tunDNS), 53)
	if err := queryTXT(ctx, tun.tnet, dnsAddr); err != nil {
		t.Fatalf("TXT before: %v", err)
	}
	short := New(nil)
	if err := short.Start(profileOf(other.Link), &Options{Mode: ModeDial}); err != nil {
		t.Fatal(err)
	}
	short.Stop()
	before, otherBefore := srv.DNSQueries(), other.Requests()
	err := queryTXT(ctx, tun.tnet, dnsAddr)
	if err != nil || srv.DNSQueries() == before || other.Requests() != otherBefore {
		t.Fatalf("TXT after a short tunnel: %v (VPN server's DNS +%d, other server +%d)", err, srv.DNSQueries()-before, other.Requests()-otherBefore)
	}
}
