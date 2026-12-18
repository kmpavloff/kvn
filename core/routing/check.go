package routing

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"kvn/core/profile"
)

// CheckResult answers "where does this go" (routing.check, docs/M5.md
// 12.1) for the compiled rules, as the engine decides it.
type CheckResult struct {
	// Query is the name or address that was checked (normalised: lower
	// case, punycode, the host of a URL).
	Query string `json:"query"`
	// Kind: "domain" or "ip".
	Kind   string `json:"kind"`
	Action string `json:"action"`
	// Via: ViaLAN, ViaDeviceRule, ViaDeviceList, ViaNetworkList or
	// ViaDefault; List and Name name the list, Entry the matching entry.
	Via  string `json:"via"`
	List string `json:"list,omitempty"`
	Name string `json:"name,omitempty"`
	// Preset is the preset's ID when a list of the catalogue decided.
	Preset string `json:"preset,omitempty"`
	Entry  string `json:"entry,omitempty"`
	// ByName: a domain entry decided (the engine sees the name only when
	// it can sniff it: TLS, HTTP, QUIC). False for a name with Via
	// ViaDefault: no entry matches the name, and for connections without a
	// name the address decides.
	ByName bool `json:"by_name"`
}

// Check checks a name, an address or a URL. The rules are matched as xray
// does: domain entries against the lower-case name ("domain:" by labels
// from the end, "full:" exactly, "keyword:" as a substring, "regexp:"
// against the lower-case name), networks against the address, the local
// network before all rules (for addresses), the first rule that matches
// wins, else the default.
func (c *Compiled) Check(query string) (*CheckResult, error) {
	q := strings.TrimSpace(query)
	if strings.Contains(q, "://") {
		u, err := url.Parse(q)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("not a name, address or URL")
		}
		q = u.Hostname()
	}
	if a, err := netip.ParseAddr(strings.Trim(q, "[]")); err == nil && a.Zone() == "" {
		return c.check("", a), nil
	}
	if ap, err := netip.ParseAddrPort(q); err == nil {
		return c.check("", ap.Addr()), nil
	}
	if h, _, ok := strings.Cut(q, ":"); ok && !strings.Contains(h, "/") {
		q = h // name:port
	}
	q = strings.TrimPrefix(q, "*.")
	name, ok := normalizeName(q)
	if !ok {
		return nil, fmt.Errorf("not a name, address or URL")
	}
	return c.check(name, netip.Addr{}), nil
}

// CheckTarget decides for a connection with a sniffed name (may be empty)
// and a destination address (may be invalid), as the engine's router does.
func (c *Compiled) CheckTarget(name string, ip netip.Addr) *CheckResult {
	return c.check(strings.ToLower(name), ip)
}

func (c *Compiled) check(name string, ip netip.Addr) *CheckResult {
	c.once.Do(c.build)
	r := &CheckResult{Query: name, Kind: "domain"}
	if name == "" {
		r.Query, r.Kind = ip.String(), "ip"
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		if c.Routing.LANBypass() && inLAN(ip) {
			r.Action, r.Via, r.Entry = profile.ActionDirect, ViaLAN, lanEntry(ip)
			return r
		}
	}
	for i, m := range c.m {
		entry, byName := "", false
		if name != "" {
			entry = m.matchName(name)
			byName = entry != ""
		}
		if entry == "" && ip.IsValid() {
			entry = m.matchIP(ip)
		}
		if entry == "" {
			continue
		}
		o := Origin{Via: ViaDeviceRule}
		if i < len(c.Origins) {
			o = c.Origins[i]
		}
		r.Action, r.Via, r.List, r.Name, r.Preset, r.Entry, r.ByName = c.Routing.Rules[i].Action, o.Via, o.List, o.Name, o.Preset, entry, byName
		return r
	}
	r.Action, r.Via = c.Routing.DefaultAction(), ViaDefault
	return r
}

var lanPrefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, len(profile.LANCIDRs))
	for i, s := range profile.LANCIDRs {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}()

func inLAN(ip netip.Addr) bool { return lanEntry(ip) != "" }

func lanEntry(ip netip.Addr) string {
	for _, p := range lanPrefixes {
		if p.Contains(ip) {
			return p.String()
		}
	}
	return ""
}

// ruleMatcher matches one compiled rule.
type ruleMatcher struct {
	full     map[string]bool
	domain   map[string]bool
	keywords []string
	regexps  []*regexp.Regexp
	reSrc    []string
	prefixes []netip.Prefix
	cidrSrc  []string
}

func (c *Compiled) build() {
	c.m = make([]ruleMatcher, len(c.Routing.Rules))
	for i, rule := range c.Routing.Rules {
		m := &c.m[i]
		m.full, m.domain = map[string]bool{}, map[string]bool{}
		for _, d := range rule.Domains {
			kind, v := profile.SplitDomainEntry(d)
			switch kind {
			case profile.KindFull:
				m.full[strings.ToLower(v)] = true
			case profile.KindDomain:
				m.domain[strings.ToLower(v)] = true
			case profile.KindKeyword:
				m.keywords = append(m.keywords, strings.ToLower(v))
			case profile.KindRegexp:
				if re, err := regexp.Compile(v); err == nil {
					m.regexps = append(m.regexps, re)
					m.reSrc = append(m.reSrc, v)
				}
			}
		}
		for _, s := range rule.CIDRs {
			if p, err := profile.ParseCIDR(s); err == nil {
				m.prefixes = append(m.prefixes, p.Masked())
				m.cidrSrc = append(m.cidrSrc, s)
			}
		}
	}
}

// matchName returns the entry that matches name (lower case), or "".
func (m *ruleMatcher) matchName(name string) string {
	if m.full[name] {
		return profile.KindFull + ":" + name
	}
	for s := name; ; {
		if m.domain[s] {
			return profile.KindDomain + ":" + s
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	for _, k := range m.keywords {
		if strings.Contains(name, k) {
			return profile.KindKeyword + ":" + k
		}
	}
	for i, re := range m.regexps {
		if re.MatchString(name) {
			return profile.KindRegexp + ":" + m.reSrc[i]
		}
	}
	return ""
}

func (m *ruleMatcher) matchIP(ip netip.Addr) string {
	for i, p := range m.prefixes {
		if p.Contains(ip) {
			return m.cidrSrc[i]
		}
	}
	return ""
}
