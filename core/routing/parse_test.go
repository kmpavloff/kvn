package routing

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"kvn/core/profile"
)

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]Entry{
		"example.com":                    {Domain: "domain:example.com"},
		"  Example.COM.  ":               {Domain: "domain:example.com"},
		"*.example.com":                  {Domain: "domain:example.com"},
		".example.com":                   {Domain: "domain:example.com"},
		"domain:example.org":             {Domain: "domain:example.org"},
		"full:A.example.com":             {Domain: "full:a.example.com"},
		"keyword:Shop":                   {Domain: "keyword:shop"},
		`regexp:^cdn[0-9]+\.example\.`:   {Domain: `regexp:^cdn[0-9]+\.example\.`},
		"рф":                             {Domain: "domain:xn--p1ai"},
		"пример.рф":                      {Domain: "domain:xn--e1afmkfd.xn--p1ai"},
		"https://www.example.net/a?b=1":  {Domain: "domain:www.example.net"},
		"https://[2001:db8::7]:8443/x":   {CIDR: "2001:db8::7"},
		"198.51.100.0/24":                {CIDR: "198.51.100.0/24"},
		"192.0.2.7":                      {CIDR: "192.0.2.7"},
		"2001:db8::/32":                  {CIDR: "2001:db8::/32"},
		"[2001:db8::1]":                  {CIDR: "2001:db8::1"},
		"_dmarc.example.com":             {Domain: "domain:_dmarc.example.com"},
		"xn--p1ai":                       {Domain: "domain:xn--p1ai"},
		"DOMAIN:Example.com":             {Domain: "domain:example.com"},
		"ru":                             {Domain: "domain:ru"},
		"http://user@example.org:80/x#y": {Domain: "domain:example.org"},
	} {
		got, err := ParseEntry(in)
		if err != nil || got != want {
			t.Errorf("ParseEntry(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "geosite:ru", "geoip:ru", "ext:x.dat:ru", "a b", "exa mple.com", "example..com",
		"regexp:(", "keyword:", "*", "a.*.example.com", "-", "198.51.100.0/33", "full:", "domain:", "example.com:443"} {
		if e, err := ParseEntry(bad); err == nil {
			t.Errorf("ParseEntry(%q) accepted: %+v", bad, e)
		}
	}
}

func TestParseDomains(t *testing.T) {
	text := "\uFEFF# a comment\n" +
		"example.com\n" +
		"  *.example.org   # inline comment\n" +
		".example.net\n" +
		"full:a.example.com\n" +
		"пример.рф\n" +
		"0.0.0.0 ads.example.com tracker.example.com\n" +
		"127.0.0.1 localhost\n" +
		"::1 ip6-localhost\n" +
		"198.51.100.0/24\n" +
		"example.com\n" + // duplicate
		"not a domain\n" +
		"\n"
	p, err := Parse(text, FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	wantD := "domain:example.com domain:example.org domain:example.net full:a.example.com domain:xn--e1afmkfd.xn--p1ai domain:ads.example.com domain:tracker.example.com"
	if p.Format != FormatDomains || strings.Join(p.Domains, " ") != wantD || strings.Join(p.CIDRs, " ") != "198.51.100.0/24" || p.Skipped != 1 {
		t.Fatalf("parsed %+v", p)
	}
	// The cidrs format keeps only addresses; domain lines are skipped.
	p, err = Parse("198.51.100.0/24\n192.0.2.1\n2001:db8::/32\nexample.com\n", FormatCIDRs)
	if err != nil || len(p.Domains) != 0 || strings.Join(p.CIDRs, " ") != "198.51.100.0/24 192.0.2.1 2001:db8::/32" || p.Skipped != 1 {
		t.Fatalf("cidrs: %+v %v", p, err)
	}
	// Auto: a list of only addresses is reported as cidrs.
	if p, err := Parse("198.51.100.0/24\n192.0.2.1\n", FormatAuto); err != nil || p.Format != FormatCIDRs {
		t.Fatalf("auto cidrs: %+v %v", p, err)
	}
}

func TestParseV2fly(t *testing.T) {
	text := `# category-example
include:category-other
example.com @ads
domain:example.org
full:www.example.net @cn @!ru
keyword:examplecdn
regexp:^img[0-9]\.example\.com$
include:another
bad line here
`
	p, err := Parse(text, FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	want := `domain:example.com domain:example.org full:www.example.net keyword:examplecdn regexp:^img[0-9]\.example\.com$`
	if p.Format != FormatV2fly || strings.Join(p.Domains, " ") != want || p.Includes != 2 || p.Skipped != 1 || len(p.CIDRs) != 0 {
		t.Fatalf("parsed %+v", p)
	}
	if _, err := Parse("include:a\ninclude:b\n", FormatV2fly); !errors.Is(err, ErrInvalid) {
		t.Fatalf("only includes: %v", err)
	}
}

func TestParseAmnezia(t *testing.T) {
	text := `[
 {"hostname": "example.com", "ip": "203.0.113.9", "ips": ["203.0.113.9", "203.0.113.10"]},
 {"hostname": "198.51.100.0/24", "ip": ""},
 {"hostname": "192.0.2.5"},
 {"hostname": "", "ip": "203.0.113.20"},
 {"hostname": "", "ips": ["203.0.113.21", "2001:db8::21"]},
 {"hostname": "Пример.РФ"},
 {"hostname": "not valid name"},
 {"other": 1}
]`
	p, err := Parse(text, FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	// Addresses next to a domain are a resolution on another device: not
	// taken.
	if p.Format != FormatAmnezia || strings.Join(p.Domains, " ") != "domain:example.com domain:xn--e1afmkfd.xn--p1ai" ||
		strings.Join(p.CIDRs, " ") != "198.51.100.0/24 192.0.2.5 203.0.113.20/32 203.0.113.21/32 2001:db8::21/128" || p.Skipped != 1 {
		t.Fatalf("parsed %+v", p)
	}
	if _, err := Parse(`{"hostname": "x"}`, FormatAmnezia); !errors.Is(err, ErrInvalid) {
		t.Fatalf("not an array: %v", err)
	}
}

// A file in another format (more than half of the lines do not parse) is
// refused as a whole; so is one without entries.
func TestParseRejects(t *testing.T) {
	for name, text := range map[string]string{
		"binary":       "\x00\x01\x02 garbage\n\x7f\x80 more\nexample.com\n",
		"prose":        "This is a letter.\nIt has words.\nexample.com\n",
		"empty":        "",
		"comments":     "# nothing\n\n# here\n",
		"mostly bad":   "a b\nc d\ne f\nexample.com\n",
		"hosts junk":   "0.0.0.0 bad..name\n0.0.0.0 also..bad\nexample.com\n",
		"amnezia junk": `[{"hostname":"a b"},{"hostname":"c d"},{"hostname":"example.com"}]`,
	} {
		if p, err := Parse(text, FormatAuto); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	// Exactly half is still accepted.
	if p, err := Parse("a b\nexample.com\n", FormatAuto); err != nil || p.Skipped != 1 {
		t.Errorf("half: %+v %v", p, err)
	}
	if _, err := Parse("x", "yaml"); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("unknown format: %v", err)
	}
}

func TestParseLimits(t *testing.T) {
	var le *LimitError
	if _, err := Parse(strings.Repeat("a", MaxFileBytes+1), FormatAuto); !errors.As(err, &le) {
		t.Fatalf("large file: %v", err)
	}
	var b strings.Builder
	for i := range profile.MaxKeywords + 1 {
		b.WriteString("keyword:k" + strconv.Itoa(i) + "\n")
	}
	if _, err := Parse(b.String(), FormatDomains); !errors.As(err, &le) {
		t.Fatalf("keywords: %v", err)
	}
	b.Reset()
	for i := range profile.MaxCIDRs + 1 {
		b.WriteString("10." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + "\n")
	}
	if _, err := Parse(b.String(), FormatCIDRs); !errors.As(err, &le) || le.What != "cidrs" {
		t.Fatalf("cidrs: %v", err)
	}
}
