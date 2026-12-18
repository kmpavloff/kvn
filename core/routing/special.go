package routing

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"kvn/core/profile"
)

// Downloaded lists (presets and lists by URL) are data from others: before
// their entries become rules they lose what no list of sites may decide
// (docs/M5.md, 17.7). The engine's own traffic does not depend on this —
// its DNS queries and the app's requests to the node take service routes
// that come before every list (internal/xrayconf, engine.DialContext) —
// but an app's traffic would: a "direct" entry for a resolver's address
// or for a local zone sends what an app does there around the VPN.

// specialZones are special-use and private-use names (RFC 6761, RFC 6762,
// RFC 7686, RFC 8375, RFC 9476, the IANA special-use domain registry, the
// .internal zone ICANN reserved, and names private networks commonly
// use): a list's entry for them or under them is dropped. Our own service
// names are under .invalid (api.kvn.invalid).
var specialZones = []string{
	"arpa", "invalid", "local", "localhost", "localdomain", "test", "example", "onion", "alt",
	"internal", "lan", "home", "corp", "intranet", "private",
	"example.com", "example.net", "example.org",
}

// SpecialName reports whether a domain entry (compiled notation, or a
// plain name) is for a special-use name or under one. keyword: and
// regexp: entries are not names and are kept.
func SpecialName(entry string) bool {
	kind, v := profile.SplitDomainEntry(entry)
	if kind == profile.KindKeyword || kind == profile.KindRegexp {
		return false
	}
	v = strings.TrimSuffix(strings.ToLower(v), ".")
	for _, z := range specialZones {
		if v == z || strings.HasSuffix(v, "."+z) {
			return true
		}
	}
	return false
}

// specialNets are networks a list may not send anywhere: the local
// networks of the LAN bypass (private, loopback, link-local, CGNAT,
// multicast, 0/8, broadcast, IPv6 ULA, link-local and multicast) and the
// other special-purpose ranges (RFC 6890: IETF protocol assignments,
// documentation, benchmarking, reserved; 6to4 relay; IPv6 documentation,
// discard, NAT64 and ORCHID).
var specialNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range append(append([]string{}, profile.LANCIDRs...),
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// publicResolvers are well-known public DNS resolvers (Cloudflare,
// Google, Quad9, OpenDNS, Yandex). A "direct" rule for one would take an
// app's or the system's encrypted DNS (Private DNS set by hand, an app's
// own DoH) with every name it resolves around the VPN, so the compiled
// "direct" rules of lists never hold them (Compile cuts them out; a
// network that holds one is split around it). "Through the VPN" keeps
// them (antifilter lists 1.1.1.1 as blocked). The engine's own DoH to
// 1.1.1.1 and 8.8.8.8 is not affected either way: it takes a service
// route before every list.
var publicResolvers = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
		"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
		"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
		"208.67.222.222", "208.67.220.220",
		"77.88.8.8", "77.88.8.1", "77.88.8.88", "77.88.8.2", "77.88.8.7", "77.88.8.3",
		"2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff",
	} {
		a := netip.MustParseAddr(s)
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}()

// CleanStats counts what CleanDownloaded removed.
type CleanStats struct {
	// SpecialNames: domain entries for special-use names.
	SpecialNames int `json:"special_names"`
	// SpecialNets: networks in (or overlapping) special-purpose ranges.
	SpecialNets int `json:"special_nets"`
	// Outside: networks outside the bounds a preset gives (CleanDownloaded's
	// within).
	Outside int `json:"outside"`
}

// CleanDownloaded removes from a downloaded list what no list may decide:
// special-use names and special-purpose networks; with within (not nil),
// also networks not inside one of its prefixes. It returns new slices.
func CleanDownloaded(c *Content, within []netip.Prefix) (*Content, CleanStats) {
	var st CleanStats
	out := &Content{Domains: make([]string, 0, len(c.Domains)), CIDRs: make([]string, 0, len(c.CIDRs))}
	for _, d := range c.Domains {
		if SpecialName(d) {
			st.SpecialNames++
			continue
		}
		out.Domains = append(out.Domains, d)
	}
	bounds := newPrefixSet(within)
	for _, s := range c.CIDRs {
		p, err := profile.ParseCIDR(s)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		if overlapsAny(p, specialNets) {
			st.SpecialNets++
			continue
		}
		if within != nil && !bounds.contains(p) {
			st.Outside++
			continue
		}
		out.CIDRs = append(out.CIDRs, s)
	}
	return out, st
}

// WithoutResolvers returns cidrs without the public resolvers' addresses
// (a network that holds one is split around it) and how many networks
// held one; cidrs itself if none does.
func WithoutResolvers(cidrs []string) ([]string, int) {
	n := 0
	for _, s := range cidrs {
		if p, err := profile.ParseCIDR(s); err == nil && overlapsAny(p.Masked(), publicResolvers) {
			n++
		}
	}
	if n == 0 {
		return cidrs, 0
	}
	out := make([]string, 0, len(cidrs)+16*n)
	for _, s := range cidrs {
		p, err := profile.ParseCIDR(s)
		if err != nil || !overlapsAny(p.Masked(), publicResolvers) {
			out = append(out, s)
			continue
		}
		for _, q := range subtract(p.Masked(), publicResolvers) {
			out = append(out, q.String())
		}
	}
	return out, n
}

func overlapsAny(p netip.Prefix, set []netip.Prefix) bool {
	for _, q := range set {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// subtract returns p without the prefixes of excl: the halves of p that
// overlap nothing are kept whole, the others split further.
func subtract(p netip.Prefix, excl []netip.Prefix) []netip.Prefix {
	for _, q := range excl {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return nil // p lies inside an excluded prefix
		}
	}
	if !overlapsAny(p, excl) {
		return []netip.Prefix{p}
	}
	lo, hi := halves(p)
	return append(subtract(lo, excl), subtract(hi, excl)...)
}

// halves splits p into its two halves.
func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits)
	b := p.Addr().AsSlice()
	i := p.Bits()
	b[i/8] |= 0x80 >> (i % 8)
	a, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(a, bits)
}

// prefixSet answers "is this prefix inside one of the set" fast: the set
// without prefixes another one holds, sorted, so the only candidate is
// the last prefix that starts at or before the address.
type prefixSet struct{ ps []netip.Prefix }

func newPrefixSet(ps []netip.Prefix) prefixSet {
	all := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		all = append(all, p.Masked())
	}
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := all[:0]
	for _, p := range all {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return prefixSet{out}
}

func (s prefixSet) contains(p netip.Prefix) bool {
	i := sort.Search(len(s.ps), func(i int) bool { return s.ps[i].Addr().Compare(p.Addr()) > 0 })
	if i == 0 {
		return false
	}
	q := s.ps[i-1]
	return q.Bits() <= p.Bits() && q.Contains(p.Addr())
}
