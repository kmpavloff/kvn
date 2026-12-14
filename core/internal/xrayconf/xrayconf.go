// Package xrayconf renders an xray-core client configuration (JSON, as
// accepted by infra/conf) from a kvn profile.
//
// Invariants (covered by tests):
//   - DNS: every query the engine answers is resolved through the tunnel.
//     Upstreams are IP literals (no bootstrap lookup), xray's own DNS
//     traffic is routed to the proxy outbound, in TUN mode port 53 is
//     hijacked to the DNS outbound, and queries that outbound does not
//     answer itself are forwarded over TCP through the proxy outbound.
//   - No logging of destinations by default: no access log, no DNS log,
//     and the error log goes through the engine's redacting sink.
//   - Traffic counters for the proxy and direct outbounds are enabled.
package xrayconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"kvn/core/profile"
)

// Tags used in the generated config.
const (
	TagProxy   = "proxy"
	TagDirect  = "direct"
	TagBlock   = "block"
	TagDNSOut  = "dns-out"
	TagDNS     = "dns-internal" // xray's own DNS client
	TagTun     = "tun-in"
	TagSocks   = "socks-in"
	TagHTTP    = "http-in"
	TunName    = "kvn0" // fixed: avoids net.Interfaces() lookups (fail on Android 11+)
	DefaultMTU = 1500
)

// Mode is the inbound side of the engine.
type Mode int

const (
	// ModeProxy exposes local SOCKS5 and/or HTTP proxies.
	ModeProxy Mode = iota
	// ModeTUN reads packets from a TUN file descriptor provided by the
	// platform (Android VpnService, Apple packet tunnel). The fd itself is
	// handed to xray through the environment, not the config.
	ModeTUN
	// ModeDial has no inbounds: only Go callers in the process dial
	// through the tunnel (the in-tunnel client API, spec 4.5).
	ModeDial
)

// Options are the engine-side settings that are not part of the profile.
type Options struct {
	Mode Mode
	// SocksListen / HTTPListen are host:port for ModeProxy; empty disables.
	SocksListen string
	HTTPListen  string
	// MTU of the TUN in ModeTUN (0: DefaultMTU).
	MTU int
	// LogLevel: "none" (default), "error", "warning", "info", "debug".
	LogLevel string
}

// LANCIDRs are the networks sent direct when the profile bypasses LAN.
// Listed explicitly so no geoip.dat is needed.
var LANCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

type obj = map[string]any

// Build renders the xray JSON config.
func Build(p *profile.Profile, o Options) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	srv, err := p.FirstVLESS()
	if err != nil {
		return nil, err
	}
	logLevel := o.LogLevel
	if logLevel == "" {
		logLevel = "none"
	}
	switch logLevel {
	case "none", "error", "warning", "info", "debug":
	default:
		return nil, fmt.Errorf("xrayconf: bad log level %q", logLevel)
	}

	inbounds, err := buildInbounds(o)
	if err != nil {
		return nil, err
	}
	dnsServers := p.DNS.Servers
	if len(dnsServers) == 0 {
		dnsServers = profile.DefaultDNS
	}

	cfg := obj{
		"log": obj{"loglevel": logLevel, "access": "none", "dnsLog": false},
		"dns": obj{
			"servers":       dnsServers,
			"queryStrategy": "UseIP",
			"tag":           TagDNS,
		},
		"inbounds":  inbounds,
		"outbounds": buildOutbounds(srv.VLESS, dnsServers[0]),
		"routing":   obj{"domainStrategy": "AsIs", "rules": buildRules(p.Routing, o.Mode)},
		"stats":     obj{},
		"policy": obj{
			"system": obj{"statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func buildInbounds(o Options) ([]any, error) {
	var in []any
	switch o.Mode {
	case ModeProxy:
		if o.SocksListen == "" && o.HTTPListen == "" {
			return nil, errors.New("xrayconf: proxy mode needs a SOCKS or HTTP listen address")
		}
		for _, x := range []struct{ tag, proto, addr string }{
			{TagSocks, "socks", o.SocksListen}, {TagHTTP, "http", o.HTTPListen},
		} {
			if x.addr == "" {
				continue
			}
			host, port, err := splitListen(x.addr)
			if err != nil {
				return nil, err
			}
			ib := obj{"tag": x.tag, "protocol": x.proto, "listen": host, "port": port}
			if x.proto == "socks" {
				ib["settings"] = obj{"auth": "noauth", "udp": true}
			}
			in = append(in, ib)
		}
	case ModeTUN:
		mtu := o.MTU
		if mtu == 0 {
			mtu = DefaultMTU
		}
		if mtu < 576 || mtu > 65535 {
			return nil, fmt.Errorf("xrayconf: bad MTU %d", mtu)
		}
		in = append(in, obj{
			"tag":      TagTun,
			"protocol": "tun",
			"settings": obj{"name": TunName, "mtu": mtu},
			// Sniff names for routing only (route lists, M5); the connection
			// still goes to the IP the app resolved through our DNS.
			"sniffing": obj{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
		})
	case ModeDial:
		in = []any{}
	default:
		return nil, fmt.Errorf("xrayconf: unknown mode %d", o.Mode)
	}
	return in, nil
}

func splitListen(addr string) (string, int, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, fmt.Errorf("xrayconf: bad listen address %q", addr)
	}
	var port int
	if _, err := fmt.Sscanf(addr[i+1:], "%d", &port); err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("xrayconf: bad listen port in %q", addr)
	}
	host := strings.Trim(addr[:i], "[]")
	if host == "" {
		host = "127.0.0.1"
	}
	return host, port, nil
}

// forwardUpstream is where the DNS outbound forwards queries other than
// A/AAAA (over TCP, through the proxy): the host of the first upstream,
// on port 53 unless a tcp:// upstream names its port.
func forwardUpstream(server string) (string, int) {
	host, port := server, 53
	tcp := strings.HasPrefix(host, "tcp://")
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil && tcp {
			port = n
		}
	}
	return strings.Trim(host, "[]"), port
}

func buildOutbounds(v *profile.VLESS, firstDNS string) []any {
	fwdHost, fwdPort := forwardUpstream(firstDNS)
	fp := v.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	reality := obj{"serverName": v.SNI, "fingerprint": fp, "publicKey": v.PublicKey, "shortId": v.ShortID}
	if v.SpiderX != "" {
		reality["spiderX"] = v.SpiderX
	}
	return []any{
		obj{
			"tag":      TagProxy,
			"protocol": "vless",
			"settings": obj{"vnext": []any{obj{
				"address": v.Address, "port": v.Port,
				"users": []any{obj{"id": v.UUID, "encryption": "none", "flow": v.Flow}},
			}}},
			"streamSettings": obj{"network": "tcp", "security": "reality", "realitySettings": reality},
		},
		obj{"tag": TagDirect, "protocol": "freedom"},
		obj{"tag": TagBlock, "protocol": "blackhole"},
		obj{
			"tag":      TagDNSOut,
			"protocol": "dns",
			"settings": obj{
				"address": fwdHost, "port": fwdPort, "network": "tcp",
				"rules": []any{
					// A and AAAA are answered by xray's DNS client (through
					// the tunnel); everything else is forwarded below.
					obj{"action": "hijack", "qType": "1,28"},
					obj{"action": "direct"},
				},
			},
			// "direct" above means "to the upstream"; the dialer proxy makes
			// that connection go through the tunnel.
			"streamSettings": obj{"sockopt": obj{"dialerProxy": TagProxy}},
		},
	}
}

func outboundFor(action string) string {
	switch action {
	case profile.ActionDirect:
		return TagDirect
	case profile.ActionBlock:
		return TagBlock
	default:
		return TagProxy
	}
}

func buildRules(r profile.Routing, mode Mode) []any {
	var rules []any
	if mode == ModeTUN {
		rules = append(rules, obj{"inboundTag": []string{TagTun}, "port": "53", "outboundTag": TagDNSOut})
	}
	// xray's own DNS queries always go through the tunnel, whatever the
	// route lists say.
	rules = append(rules, obj{"inboundTag": []string{TagDNS}, "outboundTag": TagProxy})
	if r.LANBypass() {
		rules = append(rules, obj{"ip": LANCIDRs, "outboundTag": TagDirect})
	}
	for _, l := range r.Lists {
		out := outboundFor(r.ListAction(l))
		if len(l.Domains) > 0 {
			rules = append(rules, obj{"domain": normaliseDomains(l.Domains), "outboundTag": out})
		}
		if len(l.CIDRs) > 0 {
			rules = append(rules, obj{"ip": l.CIDRs, "outboundTag": out})
		}
	}
	// Explicit default, so the outbound order does not matter.
	rules = append(rules, obj{"network": "tcp,udp", "outboundTag": outboundFor(r.DefaultAction())})
	return rules
}

func normaliseDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(d)
		if !strings.Contains(d, ":") {
			d = "domain:" + strings.TrimPrefix(d, ".")
		}
		out = append(out, d)
	}
	return out
}
