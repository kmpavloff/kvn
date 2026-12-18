package routing

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSpecialName(t *testing.T) {
	for _, n := range []string{"domain:invalid", "kvn.invalid", "full:api.kvn.invalid", "domain:localhost", "domain:local",
		"printer.local", "domain:10.in-addr.arpa", "home.arpa", "domain:arpa", "test", "a.example", "example.com", "x.onion",
		"router.lan", "corp", "domain:internal", "LOCALHOST."} {
		if !SpecialName(n) {
			t.Errorf("%s is not special", n)
		}
	}
	for _, n := range []string{"domain:ru", "yandex", "domain:sberbank.ru", "examples.com", "mylocal.ru", "keyword:local", "regexp:.*\\.invalid$"} {
		if SpecialName(n) {
			t.Errorf("%s is special", n)
		}
	}
}

func TestCleanNetworks(t *testing.T) {
	c, st := CleanDownloaded(&Content{CIDRs: []string{"5.8.0.0/16", "10.1.0.0/16", "100.64.0.0/10", "0.0.0.0/0", "224.0.0.1",
		"198.51.100.0/24", "fd00::/8", "2a02:6b8::/32", "::ffff:192.168.0.1", "8.0.0.0/7", "2001:db8::1"}},
		[]netip.Prefix{netip.MustParsePrefix("5.0.0.0/8"), netip.MustParsePrefix("2a02::/16"), netip.MustParsePrefix("8.0.0.0/6")})
	if got := strings.Join(c.CIDRs, " "); got != "5.8.0.0/16 2a02:6b8::/32 8.0.0.0/7" || st.SpecialNets != 8 {
		t.Fatalf("%s %+v", got, st)
	}
	// Outside the bounds.
	_, st = CleanDownloaded(&Content{CIDRs: []string{"5.8.0.0/16", "6.0.0.0/8", "4.0.0.0/7"}}, []netip.Prefix{netip.MustParsePrefix("5.0.0.0/8"), netip.MustParsePrefix("4.0.0.0/8")})
	if st.Outside != 2 {
		t.Fatalf("outside %+v", st)
	}
	// Resolvers are cut out of a network, the rest stays.
	out, n := WithoutResolvers([]string{"8.8.0.0/16", "5.8.0.0/16", "1.1.1.1/32", "2606:4700:4700::/48"})
	if n != 3 {
		t.Fatalf("%d networks with resolvers", n)
	}
	has := func(a string) bool {
		ip := netip.MustParseAddr(a)
		for _, s := range out {
			if netip.MustParsePrefix(s).Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, a := range []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "2606:4700:4700::1111"} {
		if has(a) {
			t.Errorf("%s still in %v", a, out)
		}
	}
	for _, a := range []string{"8.8.8.9", "8.8.0.1", "8.8.255.255", "5.8.1.1", "2606:4700:4700::1112"} {
		if !has(a) {
			t.Errorf("%s lost", a)
		}
	}
	if same, n := WithoutResolvers([]string{"5.8.0.0/16"}); n != 0 || len(same) != 1 {
		t.Fatal("a list without resolvers changed")
	}
}
