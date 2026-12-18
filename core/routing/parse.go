package routing

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"kvn/core/profile"
)

// List formats (docs/M5.md, 6.1).
const (
	FormatAuto    = "auto"
	FormatDomains = "domains" // one domain, address or network per line, hosts lines
	FormatCIDRs   = "cidrs"   // one address or network per line
	FormatAmnezia = "amnezia" // AmneziaVPN's site list JSON
	FormatV2fly   = "v2fly"   // domain-list-community data files
)

// Parsed is a list after parsing: entries in the compiled notation
// (profile.Rule), without duplicates, in the order of the file.
type Parsed struct {
	Format  string   `json:"format"`
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
	// Skipped counts lines (or Amnezia entries) that did not parse;
	// Includes counts v2fly "include:" lines, which are not followed.
	Skipped  int `json:"skipped"`
	Includes int `json:"includes,omitempty"`
}

// Counts returns the sizes of the list.
func (p *Parsed) Counts() profile.Counts {
	var c profile.Counts
	c.Add(p.Domains, p.CIDRs)
	return c
}

// Parse reads a list in format (FormatAuto to detect it). It fails with
// ErrInvalid if more than half of the lines that are not comments do not
// parse (another format) or nothing parses, and with a *LimitError if the
// text or the list is larger than the limits.
func Parse(text, format string) (*Parsed, error) {
	if len(text) > MaxFileBytes {
		return nil, &LimitError{What: "bytes", N: len(text), Max: MaxFileBytes, Key: profile.LimitFileBytes}
	}
	text = strings.TrimPrefix(text, "\uFEFF")
	if format == "" || format == FormatAuto {
		format = detect(text)
	}
	b := newBuilder()
	switch format {
	case FormatDomains, FormatCIDRs:
		b.lines(text, func(line string) bool { return b.textLine(line, format == FormatDomains) })
	case FormatV2fly:
		b.lines(text, b.v2flyLine)
	case FormatAmnezia:
		if err := b.amnezia(text); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("routing: unknown list format %q", format)
	}
	p := &Parsed{Format: format, Domains: b.domains, CIDRs: b.cidrs, Skipped: b.skipped, Includes: b.includes}
	if format == FormatDomains && len(p.Domains) == 0 && len(p.CIDRs) > 0 {
		p.Format = FormatCIDRs
	}
	if p.Domains == nil {
		p.Domains = []string{}
	}
	if p.CIDRs == nil {
		p.CIDRs = []string{}
	}
	good := b.good
	switch {
	case good == 0 && b.skipped == 0 && p.Includes > 0:
		return nil, invalidf("only include: lines, which are not followed")
	case good == 0 && b.skipped == 0:
		return nil, invalidf("no entries")
	case b.skipped*2 > good+b.skipped:
		return nil, invalidf("%d of %d lines do not parse as %s", b.skipped, good+b.skipped, format)
	}
	if err := p.Counts().Check(); err != nil {
		return nil, err
	}
	return p, nil
}

// detect guesses the format: a JSON array is Amnezia's, include: lines or
// @attributes are v2fly's, anything else is text lines.
func detect(text string) string {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "[") {
		return FormatAmnezia
	}
	sc := bufio.NewScanner(strings.NewReader(t))
	sc.Buffer(make([]byte, 64<<10), MaxFileBytes)
	for n := 0; sc.Scan() && n < 2000; n++ {
		line := stripComment(sc.Text())
		if strings.HasPrefix(line, "include:") {
			return FormatV2fly
		}
		if f := strings.Fields(line); len(f) > 1 && strings.HasPrefix(f[1], "@") {
			return FormatV2fly
		}
	}
	return FormatDomains
}

type builder struct {
	domains, cidrs []string
	seen           map[string]bool
	good, skipped  int
	includes       int
}

func newBuilder() *builder { return &builder{seen: map[string]bool{}} }

func (b *builder) addDomain(d string) {
	if !b.seen[d] {
		b.seen[d] = true
		b.domains = append(b.domains, d)
	}
}

func (b *builder) addCIDR(c string) {
	if !b.seen[c] {
		b.seen[c] = true
		b.cidrs = append(b.cidrs, c)
	}
}

// lines feeds each line that is not empty or a comment to fn, which
// reports whether it parsed.
func (b *builder) lines(text string, fn func(line string) bool) {
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), MaxFileBytes)
	for sc.Scan() {
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}
		if fn(line) {
			b.good++
		}
	}
}

// stripComment removes a '#' comment and surrounding space.
func stripComment(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

// hostsNames are names of hosts files that are not sites.
var hostsNames = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true,
	"broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "0.0.0.0": true}

// textLine parses a line of the domains (domains true) or cidrs format.
// A line it ignores on purpose (a hosts line for localhost) counts as
// parsed.
func (b *builder) textLine(line string, domains bool) bool {
	f := strings.Fields(line)
	if len(f) >= 2 {
		// hosts: "0.0.0.0 example.com [more names]".
		if _, err := profile.ParseCIDR(f[0]); err != nil || strings.Contains(f[0], "/") || !domains {
			b.skipped++
			return false
		}
		ok := true
		for _, n := range f[1:] {
			if hostsNames[strings.ToLower(n)] {
				continue
			}
			name, valid := normalizeName(n)
			if !valid {
				ok = false
				continue
			}
			b.addDomain(profile.KindDomain + ":" + name)
		}
		if !ok {
			b.skipped++
		}
		return ok
	}
	e, err := ParseEntry(f[0])
	if err != nil || (e.Domain != "" && !domains) {
		b.skipped++
		return false
	}
	if e.CIDR != "" {
		b.addCIDR(e.CIDR)
	} else {
		b.addDomain(e.Domain)
	}
	return true
}

// v2flyLine parses a line of a domain-list-community data file:
// "[domain:|full:|keyword:|regexp:]value [@attr ...]"; include: lines are
// counted and skipped.
func (b *builder) v2flyLine(line string) bool {
	f := strings.Fields(line)
	for _, a := range f[1:] {
		if !strings.HasPrefix(a, "@") {
			b.skipped++
			return false
		}
	}
	if strings.HasPrefix(f[0], "include:") {
		b.includes++
		return false
	}
	e, err := ParseEntry(f[0])
	if err != nil || e.Domain == "" {
		b.skipped++
		return false
	}
	b.addDomain(e.Domain)
	return true
}

// amnezia parses AmneziaVPN's site list: [{"hostname", "ip", "ips"}].
// hostname is a domain, an address or a network; addresses resolved on
// another device (ip, ips next to a domain) are not taken.
func (b *builder) amnezia(text string) error {
	var items []struct {
		Hostname string   `json:"hostname"`
		IP       string   `json:"ip"`
		IPs      []string `json:"ips"`
	}
	if err := json.Unmarshal([]byte(text), &items); err != nil {
		return invalidf("not an Amnezia site list (JSON array of {\"hostname\", \"ip\"})")
	}
	for _, it := range items {
		if h := strings.TrimSpace(it.Hostname); h != "" {
			e, err := ParseEntry(h)
			if err != nil {
				b.skipped++
				continue
			}
			if e.CIDR != "" {
				b.addCIDR(e.CIDR)
			} else {
				b.addDomain(e.Domain)
			}
			b.good++
			continue
		}
		var got, bad bool
		for _, ip := range append([]string{it.IP}, it.IPs...) {
			if ip = strings.TrimSpace(ip); ip == "" {
				continue
			}
			if p, err := profile.ParseCIDR(ip); err == nil {
				b.addCIDR(p.String())
				got = true
			} else {
				bad = true
			}
		}
		switch {
		case got:
			b.good++
		case bad:
			b.skipped++
		}
	}
	return nil
}

// Entry is one parsed entry: a domain in the compiled notation or a
// network.
type Entry struct {
	Domain string // "domain:example.com", "full:…", "keyword:…", "regexp:…"
	CIDR   string // "198.51.100.0/24", a bare address as a host prefix
}

// ParseEntry parses one entry as a person types it or a list has it:
// "example.com" (the domain and its subdomains; "*.example.com" and
// ".example.com" mean the same), "full:", "domain:", "keyword:",
// "regexp:" as in xray, an internationalised name (to punycode), a URL
// (its host), an address or a network. geosite:, geoip: and ext: are not
// accepted (no xray data files).
func ParseEntry(s string) (Entry, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Entry{}, fmt.Errorf("empty entry")
	}
	kind, v := profile.KindDomain, s
	if i := strings.IndexByte(s, ':'); i > 0 && !strings.Contains(s, "://") {
		switch k := strings.ToLower(s[:i]); k {
		case profile.KindDomain, profile.KindFull, profile.KindKeyword, profile.KindRegexp:
			kind, v = k, s[i+1:]
		default:
			// An address with a colon (IPv6) is handled below; anything else
			// with a prefix is a prefix we do not support.
			if _, err := profile.ParseCIDR(strings.Trim(s, "[]")); err != nil {
				return Entry{}, fmt.Errorf("unsupported entry")
			}
		}
	}
	switch kind {
	case profile.KindKeyword:
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || strings.ContainsAny(v, " \t") || !utf8.ValidString(v) {
			return Entry{}, fmt.Errorf("bad keyword entry")
		}
		return Entry{Domain: kind + ":" + v}, nil
	case profile.KindRegexp:
		d := kind + ":" + v
		if err := profile.ValidateDomainEntry(d); err != nil {
			return Entry{}, err
		}
		return Entry{Domain: d}, nil
	case profile.KindFull:
		name, ok := normalizeName(v)
		if !ok {
			return Entry{}, fmt.Errorf("bad name in entry")
		}
		return Entry{Domain: kind + ":" + name}, nil
	}
	if kind == profile.KindDomain && v == s {
		// No prefix: a URL, an address or a network, or a name.
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil || u.Hostname() == "" {
				return Entry{}, fmt.Errorf("bad URL entry")
			}
			v = u.Hostname()
		}
		if p, err := profile.ParseCIDR(strings.Trim(v, "[]")); err == nil {
			return Entry{CIDR: canonicalCIDR(p.String(), v)}, nil
		}
		v = strings.TrimPrefix(v, "*.")
	}
	v = strings.TrimPrefix(v, ".")
	name, ok := normalizeName(v)
	if !ok {
		return Entry{}, fmt.Errorf("bad name in entry")
	}
	return Entry{Domain: profile.KindDomain + ":" + name}, nil
}

// canonicalCIDR keeps a prefix as written (xray masks host bits itself)
// but a bare address without "/n".
func canonicalCIDR(prefix, written string) string {
	if !strings.Contains(written, "/") {
		return strings.Trim(written, "[]")
	}
	return prefix
}

// normalizeName returns the lower-case ASCII form of a host name (IDN in
// punycode, no trailing dot) and whether it is a valid name.
func normalizeName(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" {
		return "", false
	}
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if !ascii {
		a, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", false
		}
		s = a
	}
	s = strings.ToLower(s)
	return s, profile.ValidName(s)
}
