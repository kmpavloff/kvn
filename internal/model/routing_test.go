package model

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"kvn/internal/state"
)

func goodRouting() Routing {
	return Routing{Mode: RoutingModeExcept, Lists: []RoutingList{
		{ID: "ru-direct", Name: "Российские сайты", Action: RoutingDirect, Preset: "ru-direct"},
		{ID: "work", Name: "Рабочие сервисы", Action: RoutingProxy,
			Domains: []string{"domain:example.com", "full:a.example.org", "keyword:corp", "regexp:^x[0-9]+\\.example\\.net$", "xn--p1ai"},
			CIDRs:   []string{"198.51.100.0/24", "2001:db8::1", "203.0.113.7"}},
		{ID: "blocked", Action: RoutingProxy, URL: "https://lists.example.org/blocked.lst", Format: "domains"},
		{ID: "future", Action: RoutingDirect, Preset: "kz-direct"}, // not in this catalogue: devices skip it
		{ID: "ads", Action: RoutingBlock, Domains: []string{"domain:ads.example.com"}},
	}}
}

func TestRoutingValidate(t *testing.T) {
	r := goodRouting()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if e, err := Decode(rec(KindRouting, "0123456789abcdef", r)); err != nil || e.(*Routing).Mode != RoutingModeExcept {
		t.Fatalf("decode: %v", err)
	}
	if err := (&Routing{}).Validate(); err != nil {
		t.Fatalf("empty: %v", err)
	}
	edit := func(f func(r *Routing)) Routing {
		r := goodRouting()
		r.Lists = append([]RoutingList{}, r.Lists...)
		f(&r)
		return r
	}
	bad := map[string]Routing{
		"mode":               edit(func(r *Routing) { r.Mode = "network" }),
		"id":                 edit(func(r *Routing) { r.Lists[1].ID = "a b" }),
		"empty id":           edit(func(r *Routing) { r.Lists[1].ID = "" }),
		"duplicate id":       edit(func(r *Routing) { r.Lists[2].ID = "work" }),
		"control in name":    edit(func(r *Routing) { r.Lists[1].Name = "a\nb" }),
		"long name":          edit(func(r *Routing) { r.Lists[1].Name = strings.Repeat("я", 101) }),
		"no source":          edit(func(r *Routing) { r.Lists[0].Preset = "" }),
		"two sources":        edit(func(r *Routing) { r.Lists[0].URL = "https://example.org/x" }),
		"preset syntax":      edit(func(r *Routing) { r.Lists[0].Preset = "RU_direct" }),
		"action":             edit(func(r *Routing) { r.Lists[0].Action = "" }),
		"unknown action":     edit(func(r *Routing) { r.Lists[0].Action = "tunnel" }),
		"format without url": edit(func(r *Routing) { r.Lists[1].Format = "domains" }),
		"unknown format":     edit(func(r *Routing) { r.Lists[2].Format = "geosite" }),
		"http":               edit(func(r *Routing) { r.Lists[2].URL = "http://lists.example.org/x" }),
		"private url":        edit(func(r *Routing) { r.Lists[2].URL = "https://192.168.1.1/x" }),
		"service name url":   edit(func(r *Routing) { r.Lists[2].URL = "https://api.kvn.invalid/x" }),
		"user in url":        edit(func(r *Routing) { r.Lists[2].URL = "https://u:p@example.org/x" }),
		"long url":           edit(func(r *Routing) { r.Lists[2].URL = "https://example.org/" + strings.Repeat("a", 500) }),
		"same url": edit(func(r *Routing) {
			r.Lists = append(r.Lists, RoutingList{ID: "x", Action: RoutingProxy, URL: r.Lists[2].URL})
		}),
		"upper-case domain": edit(func(r *Routing) { r.Lists[1].Domains = []string{"domain:Example.com"} }),
		"unicode domain":    edit(func(r *Routing) { r.Lists[1].Domains = []string{"domain:пример.рф"} }),
		"geosite":           edit(func(r *Routing) { r.Lists[1].Domains = []string{"geosite:ru"} }),
		"bad regexp":        edit(func(r *Routing) { r.Lists[1].Domains = []string{"regexp:("} }),
		"bad cidr":          edit(func(r *Routing) { r.Lists[1].CIDRs = []string{"198.51.100.0/33"} }),
		"zone":              edit(func(r *Routing) { r.Lists[1].CIDRs = []string{"fe80::1%eth0"} }),
		"direct 0/0": edit(func(r *Routing) {
			r.Lists[0] = RoutingList{ID: "all", Action: RoutingDirect, CIDRs: []string{"0.0.0.0/0"}}
		}),
		"direct ::/0": edit(func(r *Routing) { r.Lists[0] = RoutingList{ID: "all", Action: RoutingDirect, CIDRs: []string{"::/0"}} }),
		"direct /7": edit(func(r *Routing) {
			r.Lists[0] = RoutingList{ID: "all", Action: RoutingDirect, CIDRs: []string{"2.0.0.0/7"}}
		}),
		"direct v6 /15": edit(func(r *Routing) {
			r.Lists[0] = RoutingList{ID: "all", Action: RoutingDirect, CIDRs: []string{"2a00::/15"}}
		}),
		"direct mapped /100": edit(func(r *Routing) {
			r.Lists[0] = RoutingList{ID: "all", Action: RoutingDirect, CIDRs: []string{"::ffff:0.0.0.0/100"}}
		}),
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "example") || strings.Contains(err.Error(), "198.51") {
			t.Errorf("%s: the error names an entry or URL: %v", name, err)
		}
		if _, err := Decode(rec(KindRouting, "0123456789abcdef", r)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// Wide networks through the VPN are fine (a "only selected" list).
	wide := Routing{Lists: []RoutingList{{ID: "all", Action: RoutingProxy, CIDRs: []string{"0.0.0.0/0", "::/0"}}}}
	if err := wide.Validate(); err != nil {
		t.Fatalf("wide proxy: %v", err)
	}
	direct8 := Routing{Lists: []RoutingList{{ID: "x", Action: RoutingDirect, CIDRs: []string{"2.0.0.0/8", "2a00::/16"}}}}
	if err := direct8.Validate(); err != nil {
		t.Fatalf("direct /8 and /16: %v", err)
	}
}

func TestRoutingLimits(t *testing.T) {
	lists := func(n int) Routing {
		r := Routing{}
		for i := range n {
			r.Lists = append(r.Lists, RoutingList{ID: fmt.Sprintf("l%d", i), Action: RoutingProxy, Domains: []string{"domain:example.com"}})
		}
		return r
	}
	if r := lists(MaxRoutingLists); r.Validate() != nil {
		t.Fatal(r.Validate())
	}
	var le *RoutingLimitError
	if r := lists(MaxRoutingLists + 1); !errors.As(r.Validate(), &le) || le.What != "lists" {
		t.Fatalf("17 lists: %v", r.Validate())
	}
	entries := func(n int) Routing {
		l := RoutingList{ID: "x", Action: RoutingProxy}
		for i := range n {
			l.CIDRs = append(l.CIDRs, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
		}
		return Routing{Lists: []RoutingList{l}}
	}
	if r := entries(MaxRoutingEntries); r.Validate() != nil {
		t.Fatal(r.Validate())
	}
	if r := entries(MaxRoutingEntries + 1); !errors.As(r.Validate(), &le) || le.What != "entries" {
		t.Fatalf("2001 entries: %v", r.Validate())
	}
	kw := Routing{Lists: []RoutingList{{ID: "x", Action: RoutingProxy}}}
	for i := range maxRoutingRegexps + 1 {
		kw.Lists[0].Domains = append(kw.Lists[0].Domains, fmt.Sprintf("regexp:^a%d$", i))
	}
	if !errors.As(kw.Validate(), &le) || le.What != "regexps" {
		t.Fatalf("regexps: %v", kw.Validate())
	}
	// The payload's size: 2000 long names are more than 64 KiB.
	big := Routing{Lists: []RoutingList{{ID: "x", Action: RoutingProxy}}}
	for i := range MaxRoutingEntries {
		big.Lists[0].Domains = append(big.Lists[0].Domains, fmt.Sprintf("domain:%s%d.example.com", strings.Repeat("a", 30), i))
	}
	if err := big.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err := Decode(rec(KindRouting, "0123456789abcdef", big))
	if !errors.As(err, &le) || le.What != "bytes" {
		t.Fatalf("oversized payload: %v", err)
	}
	if w, n, m := le.LimitInfo(); w != "bytes" || n <= MaxRoutingBytes || m != MaxRoutingBytes {
		t.Fatalf("limit info: %s %d %d", w, n, m)
	}
}

// NewView takes the record of its own cluster only; one it cannot read
// is reported, not taken; a tombstone leaves no rules; the newest
// version wins.
func TestRoutingView(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(pub)
	id := rep.ClusterID()
	sign := func(rid string, payload any, deleted bool) state.Record {
		t.Helper()
		var b []byte
		if payload != nil {
			b, _ = json.Marshal(payload)
		}
		r := state.Record{Kind: KindRouting, ID: rid, Version: rep.Clock.Now(), Payload: b, Deleted: deleted}
		r.Sign(priv)
		if _, err := rep.Apply(r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	sign("0123456789abcdef", goodRouting(), false)
	if v, _ := NewView(rep); v.Routing != nil {
		t.Fatal("another cluster's record taken")
	}
	sign(id, goodRouting(), false)
	if v, errs := NewView(rep); v.Routing == nil || len(v.Routing.Lists) != 5 || len(errs) != 0 {
		t.Fatalf("view: %+v %v", v.Routing, errs)
	}
	older := goodRouting()
	older.Mode = RoutingModeOnly
	old := state.Record{Kind: KindRouting, ID: id, Version: state.HLC{Wall: 1}, Payload: mustJSON(older)}
	old.Sign(priv)
	if changed, _ := rep.Apply(old); changed {
		t.Fatal("older version replaced the newer")
	}
	sign(id, map[string]any{"mode": "sometimes", "lists": []any{}}, false)
	if v, errs := NewView(rep); v.Routing != nil || v.RoutingErr == nil || len(errs) != 1 {
		t.Fatalf("unreadable: %+v %v %v", v.Routing, v.RoutingErr, errs)
	}
	sign(id, nil, true)
	if v, errs := NewView(rep); v.Routing != nil || v.RoutingErr != nil || len(errs) != 0 {
		t.Fatalf("tombstone: %+v %v", v.Routing, errs)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
