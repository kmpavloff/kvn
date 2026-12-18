package profile

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Routing is split tunnelling by address (docs/M5.md, 2.1): the compiled
// result the engine runs, not the user's settings. Modes, layers, presets
// and sources are package kvn/core/routing's business; the engine knows
// only where unmatched traffic goes and an ordered list of rules (the
// first rule that matches wins).
//
// The zero value (no routing, or Default proxy and no rules) is the M2
// behaviour: everything but the local network goes through the tunnel and
// every name is resolved through the tunnel.
type Routing struct {
	// Default is where traffic that matches no rule goes: ActionProxy
	// (default, also when empty) or ActionDirect.
	Default string `json:"default,omitempty"`
	// BypassLAN sends private, link-local and loopback addresses direct
	// (before the rules). Nil means true.
	BypassLAN *bool `json:"bypass_lan,omitempty"`
	// Rules are applied in order; the first match wins.
	Rules []Rule `json:"rules,omitempty"`
}

// Rule is a set of domains and networks with an action.
//
// Domains use xray notation: "domain:example.com" (the domain and its
// subdomains; a plain "example.com" means the same), "full:example.com"
// (exactly that name), "keyword:abc" (a substring), "regexp:..." (Go
// syntax, matched against the lower-case name). Names are lower-case
// ASCII (IDN in punycode). CIDRs are prefixes or bare addresses, IPv4 or
// IPv6.
type Rule struct {
	// Action is ActionProxy, ActionDirect or ActionBlock; always explicit.
	Action  string   `json:"action"`
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
}

// Limits of the routing section (docs/M5.md, 6.3). They are part of the
// format: the engine refuses a larger profile, whoever built it.
const (
	// MaxDomains counts every domain entry of all rules, keyword and
	// regexp entries included.
	MaxDomains  = 100000
	MaxCIDRs    = 30000
	MaxKeywords = 256
	MaxRegexps  = 32
)

// LANCIDRs are the networks sent direct when the profile bypasses the
// local network. Listed explicitly so no geoip.dat is needed.
var LANCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

// LANBypass reports whether private addresses go direct.
func (r Routing) LANBypass() bool { return r.BypassLAN == nil || *r.BypassLAN }

// DefaultAction is where traffic matching no rule goes.
func (r Routing) DefaultAction() string {
	if r.Default == ActionDirect {
		return ActionDirect
	}
	return ActionProxy
}

// Split reports whether anything can take another way than in M2: a rule,
// or direct as the default. Without it the engine renders exactly the M2
// configuration (only the LAN bypass applies).
func (r Routing) Split() bool { return len(r.Rules) > 0 || r.DefaultAction() != ActionProxy }

// Counts are the sizes of a routing section, for limits and diagnostics.
type Counts struct {
	Domains  int `json:"domains"`
	CIDRs    int `json:"cidrs"`
	Keywords int `json:"keywords"`
	Regexps  int `json:"regexps"`
}

// Add adds the entries of one rule.
func (c *Counts) Add(domains, cidrs []string) {
	c.Domains += len(domains)
	c.CIDRs += len(cidrs)
	for _, d := range domains {
		switch {
		case strings.HasPrefix(d, "keyword:"):
			c.Keywords++
		case strings.HasPrefix(d, "regexp:"):
			c.Regexps++
		}
	}
}

// Check reports the first limit the counts exceed (a *LimitError), or nil.
func (c Counts) Check() error {
	for _, l := range []struct {
		what   string
		n, max int
		key    string
	}{{"domains", c.Domains, MaxDomains, LimitDomains}, {"cidrs", c.CIDRs, MaxCIDRs, LimitCIDRs},
		{"keyword entries", c.Keywords, MaxKeywords, LimitKeywords}, {"regexp entries", c.Regexps, MaxRegexps, LimitRegexps}} {
		if l.n > l.max {
			return &LimitError{What: l.what, N: l.n, Max: l.max, Key: l.key}
		}
	}
	return nil
}

// Counts returns the sizes of all rules.
func (r Routing) Counts() Counts {
	var c Counts
	for _, rule := range r.Rules {
		c.Add(rule.Domains, rule.CIDRs)
	}
	return c
}

// LimitError is a size limit of the routing format exceeded.
type LimitError struct {
	// What names the limit in the message ("keyword entries").
	What   string
	N, Max int
	// Key names it for programs (Limit* constants; the API's
	// "limit.what"); empty: What.
	Key string
}

// Keys of the limits (LimitError.Key): the format's, the device's
// (kvn/core/routing) and the app's.
const (
	LimitDomains   = "domains"
	LimitCIDRs     = "cidrs"
	LimitKeywords  = "keywords"
	LimitRegexps   = "regexps"
	LimitRules     = "rules"      // "my sites" entries
	LimitLists     = "lists"      // lists of one access
	LimitFileBytes = "file_bytes" // an imported or downloaded list
	LimitGzipRatio = "gzip_ratio" // compression ratio of a download
	LimitPackages  = "packages"   // apps chosen for the VPN
)

func (e *LimitError) Error() string {
	return fmt.Sprintf("%d %s, more than the limit of %d", e.N, e.What, e.Max)
}

// LimitInfo returns the limit's key, the value and the limit (for the
// call interface: callapi.LimitInfo).
func (e *LimitError) LimitInfo() (string, int, int) {
	if e.Key == "" {
		return e.What, e.N, e.Max
	}
	return e.Key, e.N, e.Max
}

func (r Routing) validate() error {
	switch r.Default {
	case "", ActionProxy, ActionDirect:
	default:
		return fmt.Errorf("unknown default action %q", r.Default)
	}
	for i, rule := range r.Rules {
		switch rule.Action {
		case ActionProxy, ActionDirect, ActionBlock:
		default:
			return fmt.Errorf("rule %d: unknown action %q", i, rule.Action)
		}
		for _, c := range rule.CIDRs {
			if _, err := ParseCIDR(c); err != nil {
				return fmt.Errorf("rule %d: %w", i, err)
			}
		}
		for _, d := range rule.Domains {
			if err := ValidateDomainEntry(d); err != nil {
				return fmt.Errorf("rule %d: %w", i, err)
			}
		}
	}
	return r.Counts().Check()
}

// ParseCIDR parses a prefix or a bare address (as a host prefix).
func ParseCIDR(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("bad CIDR %q", s)
}

// Domain entry kinds (the xray prefixes).
const (
	KindDomain  = "domain"
	KindFull    = "full"
	KindKeyword = "keyword"
	KindRegexp  = "regexp"
)

// SplitDomainEntry returns the kind and value of a domain entry; a plain
// name is KindDomain.
func SplitDomainEntry(e string) (kind, value string) {
	for _, k := range []string{KindDomain, KindFull, KindKeyword, KindRegexp} {
		if v, ok := strings.CutPrefix(e, k+":"); ok {
			return k, v
		}
	}
	return KindDomain, e
}

// ValidateDomainEntry checks one domain entry: a known prefix (or none)
// and a value of the right syntax. geosite:, geoip: and ext: are refused:
// the engine has no xray data files.
func ValidateDomainEntry(e string) error {
	kind, v := SplitDomainEntry(e)
	switch kind {
	case KindDomain, KindFull:
		if !ValidName(v) {
			return fmt.Errorf("unsupported domain entry %q", e)
		}
	case KindKeyword:
		if v == "" || strings.ToLower(v) != v || strings.ContainsAny(v, " \t\r\n") {
			return fmt.Errorf("bad keyword entry %q", e)
		}
	case KindRegexp:
		if v == "" {
			return fmt.Errorf("empty regexp entry")
		}
		if _, err := regexp.Compile(v); err != nil {
			return fmt.Errorf("bad regexp entry %q", e)
		}
	}
	return nil
}

// ValidName reports whether s is a lower-case ASCII host name (letters,
// digits, '-' and '_', labels of 1-63 bytes that do not start or end with
// '-', at most 253 bytes; a single label such as a top-level domain is
// fine).
func ValidName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ParseDirectDNS parses the addresses of the local resolver a platform
// passes (vpn.start "direct_dns", docs/M5.md 8.2): IP literals, each
// optionally with a port ("192.0.2.53", "192.0.2.53:5353",
// "[2001:db8::53]:53"). Port 53 when none is given.
func ParseDirectDNS(list []string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 && ap.Addr().Zone() == "" {
			out = append(out, ap)
			continue
		}
		a, err := netip.ParseAddr(strings.Trim(s, "[]"))
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("direct_dns: %q is not an IP address", s)
		}
		out = append(out, netip.AddrPortFrom(a.Unmap(), 53))
	}
	if len(out) > 8 {
		return nil, errors.New("direct_dns: more than 8 addresses")
	}
	return out, nil
}

// FormatAddrPort is the inverse of ParseDirectDNS for one address.
func FormatAddrPort(ap netip.AddrPort) string {
	if ap.Port() == 53 {
		return ap.Addr().String()
	}
	return ap.String()
}
