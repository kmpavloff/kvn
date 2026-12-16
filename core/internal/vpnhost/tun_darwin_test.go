//go:build darwin

package vpnhost

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"kvn/core/internal/xraytest"
	"kvn/core/profile"
)

// TestSwitchKeepsTunFd switches the engine between two real (in-process)
// servers in TUN mode on one descriptor, as the platform hands it over
// once: the "TUN" is one end of a datagram socketpair carrying utun-framed
// packets, the other end a userspace TCP/IP stack standing in for the
// device's apps (as engine.TestTunModeFromFD). After each switch the
// traffic goes through the new server, the caller's descriptor stays open
// and the process does not gain descriptors.
func TestSwitchKeepsTunFd(t *testing.T) {
	srvs := []*xraytest.Server{xraytest.Start(t), xraytest.Start(t)}
	p := &profile.Profile{Version: profile.Version, Name: "tun"}
	for i, s := range srvs {
		q, err := profile.FromLinks(s.Link)
		if err != nil {
			t.Fatal(err)
		}
		srv := q.Servers[0]
		srv.ID, srv.Name = fmt.Sprintf("vless:n%d", i), fmt.Sprintf("n%d", i)
		p.Servers = append(p.Servers, srv)
	}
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
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("172.19.0.1")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	go func() {
		bufs, sizes := [][]byte{make([]byte, mtu+64)}, []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 4)
			if err != nil {
				return
			}
			for i := range n {
				b := bufs[i][:4+sizes[i]]
				b[0], b[1], b[2], b[3] = 0, 0, 0, syscall.AF_INET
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
	// An IP literal: every proxied connection ends at the server's HTTP
	// server, no DNS needed.
	client := &http.Client{Transport: &http.Transport{DialContext: tnet.DialContext, DisableKeepAlives: true}, Timeout: 30 * time.Second}
	get := func(want int) {
		t.Helper()
		before := [2]int64{srvs[0].Requests(), srvs[1].Requests()}
		const size = 256 << 10
		var lastErr error
		for range 10 { // a fresh engine needs a moment for its first connection
			resp, err := client.Get(fmt.Sprintf("http://%s/bytes?n=%d", xraytest.FakeIP, size))
			if err == nil {
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if n == size {
					lastErr = nil
					break
				}
				err = fmt.Errorf("%d bytes", n)
			}
			lastErr = err
			time.Sleep(200 * time.Millisecond)
		}
		if lastErr != nil {
			t.Fatalf("download through server %d: %v", want, lastErr)
		}
		if srvs[want].Requests() <= before[want] || srvs[1-want].Requests() != before[1-want] {
			t.Fatalf("requests %d/%d -> %d/%d, want through server %d", before[0], before[1], srvs[0].Requests(), srvs[1].Requests(), want)
		}
	}
	openFds := func() int {
		ents, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}

	h := New(func(string, any) {})
	h.SetPinStore(&memPins{})
	st, err := h.Start(StartRequest{Mode: "tun", TunFd: int32(tunFd), MTU: mtu, StatsIntervalSec: -1}, string(pj), SourceRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Stop()
	if st.Server.ID != "vless:n0" {
		t.Fatalf("started on %+v", st.Server)
	}
	get(0)
	for i := range 6 {
		id := fmt.Sprintf("vless:n%d", (i+1)%2)
		st, err := h.Select(id)
		if err != nil || st.Server.ID != id || st.State != "running" {
			t.Fatalf("switch %d: %v %+v", i, err, st)
		}
		if _, err := syscall.Getsockname(tunFd); err != nil {
			t.Fatalf("switch %d closed the caller's TUN fd: %v", i, err)
		}
		get((i + 1) % 2)
	}
	if st := h.Status(); st.Stats.Downlink < 7*(256<<10) {
		t.Fatalf("counters across switches: %+v", st.Stats)
	}
	// Engine restarts leave no descriptors behind. (Measured without
	// traffic in between: xray keeps finished connections of the
	// in-process servers open until its idle timeout, a few descriptors
	// per download, with or without switches.)
	time.Sleep(200 * time.Millisecond)
	baseline := openFds()
	for i := range 10 {
		if _, err := h.Select(fmt.Sprintf("vless:n%d", (i+1)%2)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := openFds(); n > baseline+1 {
		out, _ := exec.Command("lsof", "-p", fmt.Sprint(os.Getpid())).CombinedOutput()
		t.Fatalf("descriptors: %d before ten switches, %d after\n%s", baseline, n, out)
	}
	get(0)
	if _, err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Getsockname(tunFd); err != nil {
		t.Fatalf("stop closed the caller's TUN fd: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := tnet.DialContext(ctx, "tcp", xraytest.FakeIP.String()+":80"); err == nil {
		c.Close()
		t.Fatal("connect through the TUN after stop")
	}
}
