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
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"kvn/core/internal/xraytest"
	"kvn/core/profile"
)

// TestTunModeFromFD exercises TUN mode without root or a Network
// Extension: the "TUN" is one end of a datagram socketpair carrying utun
// framed packets (4-byte address family header, as the fd of an Apple
// packet tunnel does), and the other end is a userspace TCP/IP stack
// (gVisor, via wireguard-go's netstack) standing in for the apps on the
// device. It checks DNS through the tunnel (the name exists only on the
// tunnel's DNS server) and a TCP download through the tunnel.
//
// Not covered: a real utun device or Android TUN, routes and DNS
// settings applied by the OS, IPv6, UDP other than DNS.
func TestTunModeFromFD(t *testing.T) {
	srv := xraytest.Start(t)
	p, err := profile.FromLinks(srv.Link)
	if err != nil {
		t.Fatal(err)
	}
	// Upstream DNS: a server only reachable through the tunnel.
	p.DNS.Servers = []string{"tcp://" + srv.DNSAddr}
	pj, _ := p.JSON()

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20)
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	}
	device := os.NewFile(uintptr(fds[0]), "device-side")
	tunFd := fds[1]
	defer device.Close()
	defer syscall.Close(tunFd)

	const mtu = 1500
	dnsAddr := netip.MustParseAddr("172.19.0.2")
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.19.0.1")}, []netip.Addr{dnsAddr}, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	// device stack -> TUN fd, with the utun header.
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
	// TUN fd -> device stack.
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

	e := New(nil)
	opts := &Options{Mode: ModeTUN, TunFd: int32(tunFd), MTU: mtu}
	if os.Getenv("KVN_TEST_DEBUG") != "" {
		opts.LogLevel, opts.LogDestinations = LogDebug, true
	}
	if err := e.Start(string(pj), opts); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()

	// A second engine cannot take the TUN.
	if err := New(nil).Start(string(pj), opts); err == nil {
		t.Fatal("second TUN engine accepted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	addrs, err := tnet.LookupContextHost(ctx, "only-in-tunnel.test")
	if err != nil {
		t.Fatalf("DNS through the tunnel: %v", err)
	}
	if len(addrs) == 0 || addrs[0] != xraytest.FakeIP.String() {
		t.Fatalf("resolved %v, want %s", addrs, xraytest.FakeIP)
	}
	if srv.DNSQueries() == 0 {
		t.Fatal("tunnel DNS server got no queries")
	}
	t.Logf("resolved through the tunnel: %v (%d upstream queries)", addrs, srv.DNSQueries())

	// Other query types are forwarded over TCP through the tunnel to the
	// profile's upstream.
	before := srv.DNSQueries()
	if err := queryTXT(ctx, tnet, netip.AddrPortFrom(dnsAddr, 53)); err != nil {
		t.Fatalf("TXT query through the tunnel: %v", err)
	}
	if srv.DNSQueries() <= before {
		t.Fatal("TXT query did not reach the tunnel DNS server")
	}

	client := &http.Client{Transport: &http.Transport{DialContext: tnet.DialContext, DisableKeepAlives: true}, Timeout: 60 * time.Second}
	const size = 4 << 20
	start := time.Now()
	resp, err := client.Get(fmt.Sprintf("http://only-in-tunnel.test/bytes?n=%d", size))
	if err != nil {
		t.Fatalf("download through TUN: %v", err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || n != size {
		t.Fatalf("download through TUN: %d bytes, %v", n, err)
	}
	st := e.Stats()
	t.Logf("downloaded %d bytes through TUN in %s, stats %+v", n, time.Since(start).Round(time.Millisecond), *st)
	if st.Downlink < size {
		t.Fatalf("proxy downlink %d < %d", st.Downlink, size)
	}

	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	// The caller's fd stays open (the engine used a duplicate).
	if _, err := syscall.Getsockname(tunFd); err != nil {
		t.Fatalf("engine closed the caller's TUN fd: %v", err)
	}
	// After Stop nothing answers on the TUN.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if c, err := tnet.DialContext(ctx2, "tcp", net.JoinHostPort(xraytest.FakeIP.String(), "80")); err == nil {
		c.Close()
		t.Fatal("TCP connect through TUN after Stop")
	}
}

func queryTXT(ctx context.Context, tnet *netstack.Net, server netip.AddrPort) error {
	c, err := tnet.DialUDPAddrPort(netip.AddrPort{}, server)
	if err != nil {
		return err
	}
	defer c.Close()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("txt.only-in-tunnel.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	for range 5 {
		c.Write(q)
		buf := make([]byte, 1500)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			return err
		}
		if h.ID != 4242 || h.RCode != dnsmessage.RCodeSuccess {
			return fmt.Errorf("response %+v", h)
		}
		return nil
	}
	return errors.New("no response")
}
