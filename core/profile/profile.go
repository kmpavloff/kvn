// Package profile defines the kvn client profile: what the client app
// connects to and how it routes traffic. It is the input of the engine.
//
// A profile is JSON so that it crosses the gomobile boundary as a string and
// can later be delivered in a subscription. It is deliberately broader than
// what M2 uses: several servers (failover, M3), several protocols
// (AmneziaWG, M4) and route lists (split tunnelling, M5). The engine
// currently uses the first usable VLESS server.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Version is the profile schema version written by this package.
const Version = 1

// Protocols.
const (
	ProtocolVLESS     = "vless"
	ProtocolAmneziaWG = "amneziawg" // reserved for M4
)

// Route modes (spec 10.1).
const (
	// RouteAll sends everything through the tunnel (lists may still mark
	// entries as direct or blocked).
	RouteAll = "all"
	// RouteExceptLists sends everything through the tunnel except list
	// entries, which go direct.
	RouteExceptLists = "except"
	// RouteOnlyLists sends only list entries through the tunnel.
	RouteOnlyLists = "only"
)

// Rule actions.
const (
	ActionProxy  = "proxy"
	ActionDirect = "direct"
	ActionBlock  = "block"
)

// Profile is a complete client configuration.
type Profile struct {
	Version int      `json:"version"`
	Name    string   `json:"name,omitempty"`
	Servers []Server `json:"servers"`
	DNS     DNS      `json:"dns,omitzero"`
	Routing Routing  `json:"routing,omitzero"`
}

// Server is one way to reach the cluster: a node and a protocol.
type Server struct {
	// ID is a stable identifier (node ID + protocol), used to remember the
	// working server per network.
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol"`
	VLESS    *VLESS `json:"vless,omitempty"`
}

// VLESS holds VLESS + Reality (XTLS Vision) parameters.
type VLESS struct {
	Address     string `json:"address"`
	Port        int    `json:"port"`
	UUID        string `json:"uuid"`
	Flow        string `json:"flow"`
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"`
	SpiderX     string `json:"spider_x,omitempty"`
}

// DNS controls name resolution. All upstreams are reached through the
// tunnel; the defaults are used when Servers is empty.
type DNS struct {
	// Servers are DNS upstreams in xray notation with IP literals only
	// (no bootstrap resolution outside the tunnel): "https://1.1.1.1/dns-query",
	// "tcp://8.8.8.8:53", "1.1.1.1".
	Servers []string `json:"servers,omitempty"`
}

// DefaultDNS are the upstreams used when the profile has none: DNS over
// HTTPS to IP literals, so nothing has to be resolved before the tunnel.
var DefaultDNS = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}

// Routing is split tunnelling by address. Placeholder for M5: the engine
// renders it, but the app does not yet expose it.
type Routing struct {
	// Mode is RouteAll (default), RouteExceptLists or RouteOnlyLists.
	Mode string `json:"mode,omitempty"`
	// BypassLAN sends private, link-local and loopback addresses direct.
	// Nil means true.
	BypassLAN *bool `json:"bypass_lan,omitempty"`
	// Lists are applied in order; the first match wins.
	Lists []RouteList `json:"lists,omitempty"`
}

// RouteList is a set of domains and networks with an action. Domains use
// xray notation: "example.com" (the domain and its subdomains),
// "full:example.com", "keyword:abc", "regexp:..."; plain names are
// normalised to "domain:".
type RouteList struct {
	Name    string   `json:"name,omitempty"`
	Action  string   `json:"action,omitempty"` // empty: derived from Mode
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
}

// LANBypass reports whether private addresses go direct.
func (r Routing) LANBypass() bool { return r.BypassLAN == nil || *r.BypassLAN }

// ListAction is the effective action of a list under the routing mode.
func (r Routing) ListAction(l RouteList) string {
	if l.Action != "" {
		return l.Action
	}
	if r.Mode == RouteOnlyLists {
		return ActionProxy
	}
	if r.Mode == RouteExceptLists {
		return ActionDirect
	}
	return ActionProxy
}

// DefaultAction is where traffic matching no list goes.
func (r Routing) DefaultAction() string {
	if r.Mode == RouteOnlyLists {
		return ActionDirect
	}
	return ActionProxy
}

// Parse decodes and validates a profile.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// JSON encodes the profile.
func (p *Profile) JSON() ([]byte, error) { return json.Marshal(p) }

// Validate checks the profile for the fields the engine relies on.
func (p *Profile) Validate() error {
	if p.Version != Version {
		return fmt.Errorf("profile: unsupported version %d", p.Version)
	}
	if len(p.Servers) == 0 {
		return errors.New("profile: no servers")
	}
	for i, s := range p.Servers {
		if err := s.validate(); err != nil {
			return fmt.Errorf("profile: server %d: %w", i, err)
		}
	}
	for _, d := range p.DNS.Servers {
		if err := validateDNSServer(d); err != nil {
			return fmt.Errorf("profile: dns: %w", err)
		}
	}
	switch p.Routing.Mode {
	case "", RouteAll, RouteExceptLists, RouteOnlyLists:
	default:
		return fmt.Errorf("profile: unknown routing mode %q", p.Routing.Mode)
	}
	for _, l := range p.Routing.Lists {
		switch l.Action {
		case "", ActionProxy, ActionDirect, ActionBlock:
		default:
			return fmt.Errorf("profile: list %q: unknown action %q", l.Name, l.Action)
		}
		for _, c := range l.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				if _, err2 := netip.ParseAddr(c); err2 != nil {
					return fmt.Errorf("profile: list %q: bad CIDR %q", l.Name, c)
				}
			}
		}
		for _, d := range l.Domains {
			if strings.TrimSpace(d) == "" || strings.HasPrefix(d, "geosite:") || strings.HasPrefix(d, "ext:") {
				return fmt.Errorf("profile: list %q: unsupported domain entry %q", l.Name, d)
			}
		}
	}
	return nil
}

func (s Server) validate() error {
	switch s.Protocol {
	case ProtocolVLESS:
		if s.VLESS == nil {
			return errors.New("vless settings missing")
		}
		return s.VLESS.validate()
	case ProtocolAmneziaWG:
		return nil // not supported by the engine yet; skipped when choosing a server
	default:
		return fmt.Errorf("unknown protocol %q", s.Protocol)
	}
}

func (v *VLESS) validate() error {
	switch {
	case v.Address == "":
		return errors.New("vless: no address")
	case v.Port <= 0 || v.Port > 65535:
		return fmt.Errorf("vless: bad port %d", v.Port)
	case len(v.UUID) != 36:
		return errors.New("vless: bad uuid")
	case v.PublicKey == "":
		return errors.New("vless: no reality public key")
	case v.SNI == "":
		return errors.New("vless: no sni")
	case v.Flow != "" && v.Flow != FlowVision:
		return fmt.Errorf("vless: unsupported flow %q", v.Flow)
	}
	return nil
}

// validateDNSServer accepts only upstreams with IP literals, so resolving
// the upstream itself can never leak outside the tunnel, and rejects
// "+local" upstreams, which xray dials directly.
func validateDNSServer(s string) error {
	if strings.Contains(s, "+local") || s == "localhost" {
		return fmt.Errorf("%q would bypass the tunnel", s)
	}
	host := s
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("%q: upstream must be an IP literal", s)
	}
	return nil
}

// FirstVLESS returns the first VLESS server.
func (p *Profile) FirstVLESS() (*Server, error) {
	for i := range p.Servers {
		if p.Servers[i].Protocol == ProtocolVLESS && p.Servers[i].VLESS != nil {
			return &p.Servers[i], nil
		}
	}
	return nil, errors.New("profile: no vless server")
}
