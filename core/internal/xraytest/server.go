// Package xraytest runs a hermetic VLESS + Reality (XTLS Vision) server
// in-process with xray-core, for engine tests that need no Docker and no
// Internet: a local TLS 1.3 site as the Reality target, an HTTP server
// every proxied connection is redirected to, and a DNS server reachable
// only through the tunnel.
package xraytest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/vless/inbound" // server side, test only
	"golang.org/x/net/dns/dnsmessage"
)

// SNI is the Reality server name of the test server.
const SNI = "reality.test"

// FakeIP is what the test DNS server answers for every A query; the server
// redirects all non-DNS connections to the HTTP server anyway.
var FakeIP = net.IPv4(198, 18, 0, 10)

// Server is a running test server.
type Server struct {
	Link     string // vless:// link for a client
	HTTPAddr string // the HTTP server proxied connections end up at
	DNSAddr  string // TCP DNS server, reachable through the tunnel
	// DNSQueries counts queries the DNS server answered.
	DNSQueries func() int
	// Requests counts requests the HTTP server answered (which server a
	// tunnel went through).
	Requests func() int64
}

// TB is the part of testing.TB the server needs (so tools can use it
// too); *testing.T satisfies it.
type TB interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// Start starts the server; everything is stopped at test cleanup.
func Start(t TB) *Server {
	t.Helper()
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}

	// Reality target: a TLS 1.3 site.
	tlsL := listen()
	go serveTLS(tlsL, selfSigned(t))

	// HTTP target: GET /bytes?n=N returns N bytes.
	httpL := listen()
	var requests atomic.Int64
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		buf := bytes.Repeat([]byte("kvn-test"), 4096)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})}
	go hs.Serve(httpL)
	t.Cleanup(func() { hs.Close() })

	// DNS over TCP.
	dnsL := listen()
	queries := make(chan struct{}, 1<<16)
	go serveDNS(dnsL, queries)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uuid := "6f1c0e4a-1b2c-4d3e-8f40-5a6b7c8d9e0f"
	shortID := "a1b2c3d4"
	vlessL := listen()
	vlessPort := vlessL.Addr().(*net.TCPAddr).Port
	vlessL.Close() // xray binds it itself

	dnsPort := dnsL.Addr().(*net.TCPAddr).Port
	cfg := fmt.Sprintf(`{
  "log": {"loglevel": "none", "access": "none"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": %d, "protocol": "vless",
    "settings": {"clients": [{"id": %q, "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
      "target": %q, "serverNames": [%q], "privateKey": %q, "shortIds": [%q]}}
  }],
  "outbounds": [
    {"tag": "redirect", "protocol": "freedom", "settings": {"redirect": %q, "finalRules": [{"action": "allow"}]}},
    {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}
  ],
  "routing": {"rules": [{"port": "%d", "outboundTag": "direct"}]}
}`, vlessPort, uuid, tlsL.Addr().String(), SNI, b64(priv.Bytes()), shortID, httpL.Addr().String(), dnsPort)
	xc, err := serial.LoadJSONConfig(bytes.NewReader([]byte(cfg)))
	if err != nil {
		t.Fatalf("server config: %v", err)
	}
	inst, err := core.New(xc)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&encryption=none&security=reality&flow=xtls-rprx-vision&sni=%s&fp=chrome&pbk=%s&sid=%s#test",
		uuid, vlessPort, SNI, b64(priv.PublicKey().Bytes()), shortID)
	return &Server{
		Link:       link,
		HTTPAddr:   httpL.Addr().String(),
		DNSAddr:    dnsL.Addr().String(),
		DNSQueries: func() int { return len(queries) },
		Requests:   requests.Load,
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func selfSigned(t TB) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: SNI}, DNSNames: []string{SNI},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTLS serves a small HTTPS site. Reality probes its target on first
// use (handshake records and an HTTP response), so it has to answer.
func serveTLS(l net.Listener, cert tls.Certificate) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("<html><body>ok</body></html>"))
	}), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	srv.Serve(tls.NewListener(l, cfg))
}

// serveDNS answers A queries with FakeIP and everything else with an
// empty NOERROR, over TCP; a name whose first label is "servfail" gets
// SERVFAIL (a tunnel resolver that fails).
func serveDNS(l net.Listener, queries chan struct{}) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				var n uint16
				if binary.Read(c, binary.BigEndian, &n) != nil {
					return
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				var p dnsmessage.Parser
				h, err := p.Start(msg)
				if err != nil {
					return
				}
				q, err := p.Question()
				if err != nil {
					return
				}
				select {
				case queries <- struct{}{}:
				default:
				}
				fail := strings.HasPrefix(q.Name.String(), "servfail.")
				hdr := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
				if fail {
					hdr.RCode = dnsmessage.RCodeServerFailure
				}
				b := dnsmessage.NewBuilder(nil, hdr)
				b.EnableCompression()
				b.StartQuestions()
				b.Question(q)
				b.StartAnswers()
				if q.Type == dnsmessage.TypeA && !fail {
					var a [4]byte
					copy(a[:], FakeIP.To4())
					b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
				}
				out, err := b.Finish()
				if err != nil {
					return
				}
				binary.Write(c, binary.BigEndian, uint16(len(out)))
				c.Write(out)
			}
		}()
	}
}
