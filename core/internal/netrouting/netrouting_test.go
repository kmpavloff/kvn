package netrouting

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/internal/model"
)

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]string{
		"Kvn-Test.COM":        "domain:kvn-test.com",
		"*.kvn-test.com":      "domain:kvn-test.com",
		"https://Пример.рф/x": "domain:xn--e1afmkfd.xn--p1ai",
		"full:a.kvn-test.org": "full:a.kvn-test.org",
		"keyword:Bank":        "keyword:bank",
		"2.56.100.0/24":       "2.56.100.0/24",
		"2a00:1450::1":        "2a00:1450::1",
		"regexp:^x\\.kvn$":    "regexp:^x\\.kvn$",
	} {
		d, c, err := ParseEntry(in)
		if err != nil || d+c != want {
			t.Errorf("%q: %q %q %v", in, d, c, err)
		}
	}
	for _, bad := range []string{"", "geosite:ru", "a..b", "printer.local", "router.lan", "10.0.0.0/8", "192.168.1.1", "x.invalid", "example.com"} {
		_, _, err := ParseEntry(bad)
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
		if strings.Contains(fmt.Sprint(err), bad) && bad != "" {
			t.Errorf("%q: the error repeats the entry: %v", bad, err)
		}
	}
	if _, _, err := ParseEntry("printer.local"); !errors.Is(err, ErrSpecial) {
		t.Fatalf("special: %v", err)
	}
}

// What DisplayEntry writes, ParseEntry reads back to the same entry.
func TestDisplayRoundTrip(t *testing.T) {
	for _, e := range []string{"domain:kvn-test.com", "domain:xn--e1afmkfd.xn--p1ai", "full:www.xn--p1ai", "keyword:bank",
		"regexp:^a[0-9]+\\.kvn\\.org$", "domain:1.2.3.4", "2.56.100.0/24", "2a00:1450::/32"} {
		shown := DisplayEntries(nil, nil)
		if _, err := profile.ParseCIDR(e); err == nil {
			shown = DisplayEntries(nil, []string{e})
		} else {
			shown = DisplayEntries([]string{e}, nil)
		}
		d, c, err := ParseEntry(shown[0])
		if err != nil || d+c != e {
			t.Errorf("%s shown as %q reads back as %q%q %v", e, shown[0], d, c, err)
		}
	}
	if got := DisplayEntry("domain:xn--e1afmkfd.xn--p1ai"); got != "пример.рф" {
		t.Fatalf("IDN shown as %q", got)
	}
}

func TestLists(t *testing.T) {
	cur := []model.RoutingList{{ID: "future", Action: model.RoutingDirect, Preset: "kz-direct"}}
	ls, err := Lists([]ListReq{
		{Preset: "ru-direct"},
		{Name: "Сайты напрямую", Action: "direct", Entries: []string{"Bank.kvn-test.ru", "bank.kvn-test.ru", "2.56.100.0/24"}},
		{Action: "proxy", URL: " https://lists.example.org/x.lst ", Format: "auto"},
		{Action: "proxy", Text: "# list\nblocked.kvn-test.com\nprinter.local\n2.56.0.0/16\n"},
		{ID: "future"},
	}, cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 5 || ls[0].ID != "ru-direct" || ls[0].Action != "direct" || ls[1].ID != "list-1" ||
		strings.Join(ls[1].Domains, ",") != "domain:bank.kvn-test.ru" || ls[2].ID != "url-1" || ls[2].Name != "lists.example.org" ||
		ls[2].Format != "" || ls[2].URL != "https://lists.example.org/x.lst" || ls[3].ID != "list-2" ||
		strings.Join(ls[3].Domains, ",") != "domain:blocked.kvn-test.com" || ls[4].Preset != "kz-direct" {
		t.Fatalf("lists: %+v", ls)
	}
	if err := (&model.Routing{Lists: ls}).Validate(); err != nil {
		t.Fatal(err)
	}
	// Back to requests and again: the same lists.
	again, err := Lists(Request(ls), ls)
	if err != nil || fmt.Sprint(again) != fmt.Sprint(ls) {
		t.Fatalf("round trip: %+v %v", again, err)
	}
	for code, reqs := range map[string][]ListReq{
		"bad_request":     {{Preset: "kz-direct"}},
		"bad_request ":    {{Preset: "ru-direct", Action: "proxy"}},
		"bad_request  ":   {{Action: "proxy"}},
		"bad_request   ":  {{Action: "proxy", Entries: []string{"x.local"}}},
		"bad_request    ": {{Action: "tunnel", Entries: []string{"kvn-test.org"}}},
		"url_refused":     {{Action: "proxy", URL: "http://lists.example.org/x"}},
		"list_invalid":    {{Action: "proxy", Text: "printer.local\n"}},
	} {
		_, err := Lists(reqs, nil)
		var ne *Error
		if !errors.As(err, &ne) || ne.Code != strings.TrimSpace(code) {
			t.Errorf("%s: %v", code, err)
		}
	}
	var le *model.RoutingLimitError
	if _, err := Lists(make([]ListReq, 17), nil); !errors.As(err, &le) {
		t.Fatalf("17 lists: %v", err)
	}
}

// The record's own checks (kvn/internal/model, in the root module, which
// cannot use this module's packages) agree with the device's: a domain
// entry the engine takes is one the record takes, and the other way; a
// list URL the device downloads from is one the record takes (the record
// lets internationalised hosts through for the device to convert).
func TestRecordChecksMatchDevice(t *testing.T) {
	entries := []string{"domain:example.com", "example.com", "full:a.b", "keyword:x", "keyword:X", "keyword:", "keyword:a b",
		"regexp:^a$", "regexp:(", "regexp:", "domain:Example.com", "domain:-a.com", "domain:a-.com", "domain:a_b.com",
		"domain:" + strings.Repeat("a", 64) + ".com", "domain:" + strings.Repeat("a.", 127) + "a", "domain:xn--p1ai", "domain:пример.рф",
		"geosite:ru", "domain:a..b", "domain:", "full:", "domain:1.2.3.4", "ext:x:y", "domain:a b"}
	for _, e := range entries {
		dev := profile.ValidateDomainEntry(e) == nil
		rec := (&model.Routing{Lists: []model.RoutingList{{ID: "x", Action: "proxy", Domains: []string{e}}}}).Validate() == nil
		if dev != rec {
			t.Errorf("%q: device %v, record %v", e, dev, rec)
		}
	}
	urls := []string{"https://example.org/x", "http://example.org/x", "https://u@example.org/x", "https://10.0.0.1/x",
		"https://100.64.0.1/x", "https://127.0.0.1/x", "https://[::1]/x", "https://[fd00::1]/x", "https://[2001:4860::1]/x",
		"https://8.8.8.8/x", "https://api.kvn.invalid/x", "https://printer.local/x", "https://localhost/x", "https://intranet/x",
		"https://a_b.example.org/x", "https://exa mple.org/x", "https://example.org:8443/list", "https:///x", "ftp://example.org",
		"https://169.254.1.1/x", "https://224.0.0.1/x", "https://0.1.2.3/x", "https://[::ffff:10.0.0.1]/x", "mailto:a@b",
		"https://" + strings.Repeat("a", 600) + ".org/", "https://пример.рф/список"}
	for _, u := range urls {
		dev := routing.CheckListURL(u) == nil
		rec := model.CheckRoutingURL(u) == nil
		if dev && !rec || !dev && rec && !strings.Contains(u, "пример") {
			t.Errorf("%q: device %v, record %v", u, dev, rec)
		}
	}
}
