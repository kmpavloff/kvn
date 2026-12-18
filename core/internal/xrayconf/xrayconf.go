// Package xrayconf renders an xray-core client configuration (JSON, as
// accepted by infra/conf) from a kvn profile.
//
// Invariants (covered by tests):
//   - DNS: in TUN mode port 53 is hijacked to the DNS outbound; A and AAAA
//     queries are answered by xray's DNS client, other queries are
//     forwarded over TCP through the proxy outbound. Without split routing
//     (profile.Routing.Split) every name is resolved through the tunnel:
//     upstreams are IP literals (no bootstrap lookup) and xray's own DNS
//     traffic is routed to the proxy outbound — exactly the M2 config. With
//     split routing (docs/M5.md, 8.2) a name is resolved by the resolver of
//     the way its connection takes: the first profile rule whose domains
//     match it picks the tunnel resolver (proxy, block) or the local one
//     (direct), and a name no rule matches goes to the resolver of the
//     default action. A name a rule matches is never sent to the other
//     resolver, not even when its own fails.
//   - No logging of destinations by default: no access log, no DNS log,
//     and the error log goes through the engine's redacting sink.
//   - Traffic counters for the proxy and direct outbounds are enabled.
package xrayconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"kvn/core/profile"
)

// Tags used in the generated config.
const (
	TagProxy  = "proxy"
	TagDirect = "direct"
	TagBlock  = "block"
	TagDNSOut = "dns-out"
	TagDNS    = "dns-internal" // xray's own DNS client
	// The DNS client's queries to the tunnel and the local resolver (split
	// routing): routed to the proxy and the direct outbound.
	TagDNSProxy  = "dns-proxy"
	TagDNSDirect = "dns-direct"
	TagTun       = "tun-in"
	TagSocks     = "socks-in"
	TagHTTP      = "http-in"
	TunName      = "kvn0" // fixed: avoids net.Interfaces() lookups (fail on Android 11+)
	DefaultMTU   = 1500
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
	// TunDNS is the address of the DNS server the platform gives the TUN
	// (ModeTUN; empty: not known). Port 53 to any address is answered by
	// the engine anyway; with the address known, TCP 853 to it (DNS over
	// TLS, which the engine cannot answer) is refused at once, so systems
	// that try it first fall back to plain DNS (docs/M5.md, 8.2).
	TunDNS string
	// DirectDNS are the addresses of the local network's resolvers
	// (profile.ParseDirectDNS) for names that go direct, reached through the
	// direct outbound; empty: the system resolver ("localhost" in xray: Go's
	// resolver in the engine's process, which on Android is outside the
	// VPN). Only used with split routing.
	DirectDNS []netip.AddrPort
	// DirectDNSTunnel: no resolver of the local network is known (the
	// macOS extension could not read one, docs/M5.md 17.9): every name is
	// resolved through the tunnel, as without split routing, but the
	// connections still follow the rules. DirectDNS is ignored.
	DirectDNSTunnel bool
}

// LANCIDRs are the networks sent direct when the profile bypasses LAN.
var LANCIDRs = profile.LANCIDRs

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
	var tunDNS string
	if o.TunDNS != "" {
		a, err := netip.ParseAddr(o.TunDNS)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("xrayconf: TUN DNS %q is not an IP address", o.TunDNS)
		}
		tunDNS = a.Unmap().String()
	}
	dnsServers := p.DNS.Servers
	if len(dnsServers) == 0 {
		dnsServers = profile.DefaultDNS
	}
	var dns obj
	if p.Routing.Split() {
		var servers []any
		if o.DirectDNSTunnel {
			// No local resolver: the tunnel's, tagged as such (no domains
			// in the DNS client, so no memory for them either).
			for _, t := range dnsServers {
				servers = append(servers, obj{"address": t, "tag": TagDNSProxy})
			}
		} else {
			servers = splitDNSServers(p.Routing, dnsServers, o.DirectDNS)
		}
		dns = obj{"servers": servers, "queryStrategy": "UseIP", "tag": TagDNS}
	} else {
		dns = obj{"servers": dnsServers, "queryStrategy": "UseIP", "tag": TagDNS}
	}

	cfg := obj{
		"log":       obj{"loglevel": logLevel, "access": "none", "dnsLog": false},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": buildOutbounds(srv.VLESS, dnsServers[0]),
		"routing":   obj{"domainStrategy": "AsIs", "rules": buildRules(p.Routing, o.Mode, tunDNS)},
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

// TagFor is the outbound tag of a rule action.
func TagFor(action string) string { return outboundFor(action) }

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

func buildRules(r profile.Routing, mode Mode, tunDNS string) []any {
	var rules []any
	if mode == ModeTUN {
		rules = append(rules, obj{"inboundTag": []string{TagTun}, "port": "53", "outboundTag": TagDNSOut})
		if tunDNS != "" {
			// Before the LAN rule (the TUN DNS address is usually a private
			// one): DNS over TLS to it gets no answer from the engine, so it
			// is refused at once instead of timing out.
			rules = append(rules, obj{"inboundTag": []string{TagTun}, "ip": []string{tunDNS}, "port": "853", "network": "tcp", "outboundTag": TagBlock})
		}
	}
	if r.Split() {
		// The DNS client's queries take the way of the names they resolve
		// (splitDNSServers); untagged ones (none expected) go through the
		// tunnel.
		rules = append(rules,
			obj{"inboundTag": []string{TagDNS, TagDNSProxy}, "outboundTag": TagProxy},
			obj{"inboundTag": []string{TagDNSDirect}, "outboundTag": TagDirect})
	} else {
		// xray's own DNS queries always go through the tunnel.
		rules = append(rules, obj{"inboundTag": []string{TagDNS}, "outboundTag": TagProxy})
	}
	if r.LANBypass() {
		rules = append(rules, obj{"ip": LANCIDRs, "outboundTag": TagDirect})
	}
	for _, rule := range r.Rules {
		out := outboundFor(rule.Action)
		if len(rule.Domains) > 0 {
			rules = append(rules, obj{"domain": normaliseDomains(rule.Domains), "outboundTag": out})
		}
		if len(rule.CIDRs) > 0 {
			rules = append(rules, obj{"ip": rule.CIDRs, "outboundTag": out})
		}
	}
	// Explicit default, so the outbound order does not matter.
	rules = append(rules, obj{"network": "tcp,udp", "outboundTag": outboundFor(r.DefaultAction())})
	return rules
}

// splitDNSServers are the DNS client's servers with split routing: one
// per group of consecutive rules whose names take the same resolver, in
// rule order, then the servers of the default action.
//
// xray asks, in config order, every server whose domains match the name,
// then the servers without skipFallback, until one answers with an
// address. So each group server has skipFallback (it is never asked for
// other names) and finalQuery (once a group matches, no later server is
// asked): a name a proxy rule matches never reaches the local resolver,
// not even when the tunnel does not answer, and a name a direct rule
// matches is answered by the local resolver only — an empty AAAA answer
// there (a network without IPv6) does not send it on to the tunnel, whose
// answer would be the view from abroad. Groups after the last one that
// differs from the default are left out: their names reach the default
// resolver all the same, and every domain in a DNS server costs memory
// (docs/M5.md, 9).
func splitDNSServers(r profile.Routing, tunnel []string, direct []netip.AddrPort) []any {
	type group struct {
		local   bool
		domains []string
	}
	var groups []group
	for _, rule := range r.Rules {
		if len(rule.Domains) == 0 {
			continue
		}
		local := rule.Action == profile.ActionDirect
		if n := len(groups); n > 0 && groups[n-1].local == local {
			groups[n-1].domains = append(groups[n-1].domains, rule.Domains...)
			continue
		}
		groups = append(groups, group{local: local, domains: append([]string(nil), rule.Domains...)})
	}
	defLocal := r.DefaultAction() == profile.ActionDirect
	for len(groups) > 0 && groups[len(groups)-1].local == defLocal {
		groups = groups[:len(groups)-1]
	}
	localServer := func() obj {
		if len(direct) == 0 {
			return obj{"address": "localhost", "tag": TagDNSDirect}
		}
		return obj{"address": direct[0].Addr().String(), "port": direct[0].Port(), "tag": TagDNSDirect}
	}
	var out []any
	for _, g := range groups {
		var s obj
		var domains []string
		if g.local {
			s = localServer()
			if len(direct) > 0 {
				domains = append(domains, localZones...)
			}
		} else {
			s = obj{"address": tunnel[0], "tag": TagDNSProxy}
		}
		s["domains"] = append(domains, normaliseDomains(g.domains)...)
		s["skipFallback"] = true
		s["finalQuery"] = true
		out = append(out, s)
	}
	if defLocal {
		if len(direct) == 0 {
			out = append(out, localServer())
		}
		for i, d := range direct {
			s := obj{"address": d.Addr().String(), "port": d.Port(), "tag": TagDNSDirect}
			if i == 0 {
				s["domains"] = localZones
			}
			out = append(out, s)
		}
	} else {
		for _, t := range tunnel {
			out = append(out, obj{"address": t, "tag": TagDNSProxy})
		}
	}
	return out
}

// localZones are the names xray's own "localhost" server is asked for
// first (app/dns, localTLDsAndDotlessDomainsRules): names without a dot
// and the zones of local networks. A local server at addresses from the
// platform (direct_dns, macOS) gets them too, so that names such as
// router.lan resolve there as they do on Android (docs/M5.md, 17.2).
var localZones = []string{"regexp:^[^.]+$", "domain:local", "domain:localdomain", "domain:localhost", "domain:lan",
	"domain:home.arpa", "domain:example", "domain:invalid", "domain:test"}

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
