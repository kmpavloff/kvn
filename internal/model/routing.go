package model

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// KindRouting is the network's split tunnelling rules (docs/M5.md, 4.1):
// one per cluster, ID the cluster ID (model.NewView takes only that one),
// signed by any admin, payload Routing. Agents since M5.4 hand it to every
// device with its profile (and announce agentapi.FeatureRouting); older
// agents store and forward it as an unknown kind and do not hand it out;
// older apps store it and do not read it. Deleting it (a tombstone) takes
// the network's rules away.
const KindRouting = "routing"

// Limits of the routing record (docs/M5.md, 4.1 and 6.3): it goes to
// every device with each profile and to every replica, so big lists are
// presets or lists by URL, not entries in the record.
const (
	MaxRoutingBytes   = 64 << 10
	MaxRoutingLists   = 16
	MaxRoutingEntries = 2000 // domain and network entries of all lists
	MaxRoutingURLLen  = 512
	maxRoutingNameLen = 200
	// Domain entries by kind, as the engine's limits.
	maxRoutingKeywords = 256
	maxRoutingRegexps  = 32
)

// Routing modes the network can set for devices that follow it (the
// device side, kvn/core/routing, has its own "network" too).
const (
	RoutingModeAll    = "all"
	RoutingModeExcept = "except"
	RoutingModeOnly   = "only"
)

// Actions of a list.
const (
	RoutingProxy  = "proxy"
	RoutingDirect = "direct"
	// RoutingBlock is accepted in the record (docs/M5.md, 3.3) but no
	// admin interface offers it.
	RoutingBlock = "block"
)

// RoutingFormats are the formats of a list by URL (kvn/core/routing).
var RoutingFormats = []string{"auto", "domains", "cidrs", "amnezia", "v2fly"}

// Routing is the payload of the routing record.
type Routing struct {
	// Mode is the default mode for devices set to "as the network says":
	// all, except, only; empty: the network sets none (such devices send
	// everything through the VPN).
	Mode string `json:"mode,omitempty"`
	// Lists apply in order, after the device's own rules (docs/M5.md, 3.1).
	Lists []RoutingList `json:"lists"`
}

// RoutingList is one list of the network: exactly one source — a preset
// of the apps' catalogue (Preset; an ID an app does not know makes that
// app skip the list), entries in the record (Domains, CIDRs) or a URL the
// devices download through the tunnel (URL, Format).
type RoutingList struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Action string `json:"action"`
	Preset string `json:"preset,omitempty"`
	// Domains are in the engine's notation: "domain:example.com" (the
	// name and its subdomains), "full:", "keyword:", "regexp:"; lower-case
	// ASCII (IDN in punycode). CIDRs are prefixes or bare addresses.
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
	URL     string   `json:"url,omitempty"`
	Format  string   `json:"format,omitempty"`
}

// Source kinds of a network list.
const (
	RoutingSourcePreset = "preset"
	RoutingSourceURL    = "url"
	RoutingSourceInline = "inline"
)

// Source is where the list's content comes from.
func (l *RoutingList) Source() string {
	switch {
	case l.Preset != "":
		return RoutingSourcePreset
	case l.URL != "":
		return RoutingSourceURL
	}
	return RoutingSourceInline
}

// RoutingLimitError is a limit of the record exceeded: What is "bytes",
// "lists", "entries", "keywords" or "regexps".
type RoutingLimitError struct {
	What   string
	N, Max int
}

func (e *RoutingLimitError) Error() string {
	return fmt.Sprintf("routing: %d %s, more than the limit of %d", e.N, e.What, e.Max)
}

// LimitInfo names the limit (the app core's error "limit").
func (e *RoutingLimitError) LimitInfo() (string, int, int) { return e.What, e.N, e.Max }

// ErrRoutingURL marks a list URL that is not allowed.
var ErrRoutingURL = errors.New("routing: URL not allowed")

var presetIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ValidPresetID reports whether s is acceptable as a preset ID. The set of
// presets is the apps' catalogue and grows with app versions, so the
// record only checks the syntax.
func ValidPresetID(s string) bool { return presetIDRe.MatchString(s) }

// Validate checks the record's content (the size of the payload is
// Decode's): the mode, the lists' IDs, names, actions and sources, the
// syntax of entries and URLs, the limits, and no "direct" for very wide
// networks (0.0.0.0/0, ::/0, prefixes shorter than /8 or /16): a
// protection against a typo, not against a hostile admin (docs/M5.md,
// 13.2). What a device additionally refuses or filters (special-use names
// and networks, a URL's host that no tunnel may reach) is the device's
// (kvn/core/routing). Errors name lists and entries by position, never by
// content (agents may log them; they never log sites or URLs).
func (r *Routing) Validate() error {
	switch r.Mode {
	case "", RoutingModeAll, RoutingModeExcept, RoutingModeOnly:
	default:
		return fmt.Errorf("routing: unknown mode %q", r.Mode)
	}
	if len(r.Lists) > MaxRoutingLists {
		return &RoutingLimitError{What: "lists", N: len(r.Lists), Max: MaxRoutingLists}
	}
	var entries, keywords, regexps int
	ids, urls := map[string]bool{}, map[string]bool{}
	for i := range r.Lists {
		l := &r.Lists[i]
		n := i + 1
		sources := 0
		if l.Preset != "" {
			sources++
		}
		if l.URL != "" {
			sources++
		}
		if len(l.Domains)+len(l.CIDRs) > 0 {
			sources++
		}
		switch {
		case !ValidID(l.ID):
			return fmt.Errorf("routing: list %d: bad id", n)
		case ids[l.ID]:
			return fmt.Errorf("routing: list %d: duplicate id %q", n, l.ID)
		case !validRoutingName(l.Name):
			return fmt.Errorf("routing: list %d: bad name", n)
		case sources != 1:
			return fmt.Errorf("routing: list %d: needs exactly one source (preset, entries or url)", n)
		case l.Preset != "" && !ValidPresetID(l.Preset):
			return fmt.Errorf("routing: list %d: bad preset id", n)
		case l.Format != "" && l.URL == "":
			return fmt.Errorf("routing: list %d: a format is only for a list by URL", n)
		}
		ids[l.ID] = true
		switch l.Action {
		case RoutingProxy, RoutingDirect, RoutingBlock:
		default:
			return fmt.Errorf("routing: list %d: unknown action %q", n, l.Action)
		}
		if l.URL != "" {
			if err := CheckRoutingURL(l.URL); err != nil {
				return fmt.Errorf("routing: list %d: %w", n, err)
			}
			if urls[l.URL] {
				return fmt.Errorf("routing: list %d: the same URL twice", n)
			}
			urls[l.URL] = true
			if l.Format != "" && !validFormat(l.Format) {
				return fmt.Errorf("routing: list %d: unknown format %q", n, l.Format)
			}
		}
		for j, d := range l.Domains {
			kind, err := checkDomainEntry(d)
			if err != nil {
				return fmt.Errorf("routing: list %d: domain entry %d: %w", n, j+1, err)
			}
			switch kind {
			case "keyword":
				keywords++
			case "regexp":
				regexps++
			}
		}
		for j, c := range l.CIDRs {
			p, err := ParseRoutingCIDR(c)
			if err != nil {
				return fmt.Errorf("routing: list %d: network entry %d: %w", n, j+1, err)
			}
			if l.Action == RoutingDirect && tooWide(p) {
				return fmt.Errorf("routing: list %d: network entry %d is too wide to send direct (shorter than /8 for IPv4, /16 for IPv6)", n, j+1)
			}
		}
		entries += len(l.Domains) + len(l.CIDRs)
	}
	switch {
	case entries > MaxRoutingEntries:
		return &RoutingLimitError{What: "entries", N: entries, Max: MaxRoutingEntries}
	case keywords > maxRoutingKeywords:
		return &RoutingLimitError{What: "keywords", N: keywords, Max: maxRoutingKeywords}
	case regexps > maxRoutingRegexps:
		return &RoutingLimitError{What: "regexps", N: regexps, Max: maxRoutingRegexps}
	}
	return nil
}

// Entries counts the domain and network entries of all lists.
func (r *Routing) Entries() int {
	n := 0
	for _, l := range r.Lists {
		n += len(l.Domains) + len(l.CIDRs)
	}
	return n
}

func validFormat(f string) bool {
	for _, x := range RoutingFormats {
		if f == x {
			return true
		}
	}
	return false
}

// validRoutingName: at most maxRoutingNameLen bytes of UTF-8 text without
// control or format characters.
func validRoutingName(s string) bool {
	if len(s) > maxRoutingNameLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// tooWide: a prefix shorter than /8 (IPv4) or /16 (IPv6); an IPv4 prefix
// written in IPv6 counts as IPv4.
func tooWide(p netip.Prefix) bool {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits()-96 < 8
	}
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 16
}

// ParseRoutingCIDR parses a network entry: a prefix, or a bare address (a
// host prefix), without a zone.
func ParseRoutingCIDR(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, errors.New("not a network or address")
}

// checkDomainEntry checks a domain entry in the engine's notation (the
// rules of kvn/core/profile.ValidateDomainEntry, which a test in the core
// module keeps in step with this one) and returns its kind. Errors do not
// repeat the entry: an agent may log them, and it never logs sites.
func checkDomainEntry(e string) (string, error) {
	kind, v := "domain", e
	for _, k := range []string{"domain", "full", "keyword", "regexp"} {
		if x, ok := strings.CutPrefix(e, k+":"); ok {
			kind, v = k, x
			break
		}
	}
	switch kind {
	case "domain", "full":
		if !validHostName(v) {
			return "", errors.New("not a lower-case ASCII host name")
		}
	case "keyword":
		if v == "" || strings.ToLower(v) != v || strings.ContainsAny(v, " \t\r\n") {
			return "", errors.New("bad keyword entry")
		}
	case "regexp":
		if v == "" {
			return "", errors.New("empty regexp entry")
		}
		if _, err := regexp.Compile(v); err != nil {
			return "", errors.New("bad regexp entry")
		}
	}
	return kind, nil
}

// validHostName: a lower-case ASCII host name (letters, digits, '-' and
// '_', labels of 1-63 bytes that do not start or end with '-', at most 253
// bytes; a single label is fine).
func validHostName(s string) bool {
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

// routingLAN are the local and special networks a list's URL may not point
// to (kvn/core/profile.LANCIDRs and more): through the tunnel they would
// reach the node itself or nothing.
var routingLAN = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8", "::1/128", "::/128"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// CheckRoutingURL checks a list's URL by the rules of the devices'
// downloads (kvn/core/routing.CheckListURL, kept in step by a test in the
// core module): https, at most MaxRoutingURLLen bytes, no user name, and a
// host that is a public name or address — not an IP literal of a local or
// special network, not localhost, not in .invalid, .local or .localhost,
// not a name without a dot. Errors wrap ErrRoutingURL and do not repeat
// the URL.
func CheckRoutingURL(raw string) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrRoutingURL, why) }
	if len(raw) > MaxRoutingURLLen {
		return refuse("longer than 512 bytes")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return refuse("does not parse")
	case u.Scheme != "https":
		return refuse("not https")
	case u.User != nil:
		return refuse("has a user name")
	case u.Opaque != "":
		return refuse("not a hierarchical URL")
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "" {
		return refuse("no host")
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
			return refuse("a private or special address")
		}
		for _, p := range routingLAN {
			if p.Contains(a) {
				return refuse("a private or special address")
			}
		}
		return nil
	}
	if !strings.Contains(h, ".") {
		return refuse("a name without a dot")
	}
	for _, zone := range []string{"localhost", "invalid", "local"} {
		if h == zone || strings.HasSuffix(h, "."+zone) {
			return refuse("a local or reserved name")
		}
	}
	for i := 0; i < len(h); i++ {
		if h[i] >= utf8.RuneSelf {
			return nil // an internationalised name: the device converts it
		}
	}
	if !validHostName(h) {
		return refuse("not a host name")
	}
	return nil
}
