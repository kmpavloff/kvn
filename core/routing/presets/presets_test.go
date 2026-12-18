package presets

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
)

// The snapshots built into the app read back, have a date, fit the limits
// with room to spare and the actions and order of docs/M5.md 7.
func TestSnapshots(t *testing.T) {
	if len(All()) != 4 || All()[0].ID != RuBlocked || All()[1].ID != RuBlockedFull || All()[2].ID != RuDirect || All()[3].ID != RuDirectIP {
		t.Fatalf("catalogue order: %v", All())
	}
	for _, p := range All() {
		if Get(p.ID) != p || Rank(p.ID) < 0 || len(p.Sources) == 0 || p.Every < 24*time.Hour {
			t.Fatalf("%s: catalogue entry %+v", p.ID, p)
		}
		for _, s := range p.Sources {
			for _, u := range s.URLs {
				if err := routing.CheckListURL(u); err != nil {
					t.Errorf("%s: %v", u, err)
				}
			}
		}
		s := p.Snapshot()
		if p.Heavy && s != nil {
			t.Fatalf("%s: a heavy preset with a snapshot", p.ID)
		}
		if s == nil {
			continue
		}
		var c profile.Counts
		c.Add(s.Content.Domains, s.Content.CIDRs)
		if s.Date.IsZero() || c.Domains < 300 || c.Domains > 5000 || c.CIDRs > 5000 || c.Keywords+c.Regexps > 0 {
			t.Fatalf("%s: snapshot of %s: %+v", p.ID, s.Date, c)
		}
		// Nothing a list may not decide.
		if clean, st := routing.CleanDownloaded(&s.Content, nil); len(clean.Domains) != c.Domains || len(clean.CIDRs) != c.CIDRs {
			t.Fatalf("%s: the snapshot holds special entries: %+v", p.ID, st)
		}
		t.Logf("%s: %d domains, %d networks, %s", p.ID, c.Domains, c.CIDRs, s.Date.Format(time.DateOnly))
	}
	if Get("geosite-ru") != nil || Rank("x") != 4 {
		t.Fatal("unknown preset")
	}
	if Get(RuDirect).Action != profile.ActionDirect || Get(RuDirectIP).Action != profile.ActionDirect || Get(RuBlocked).Action != profile.ActionProxy || Get(RuBlockedFull).Action != profile.ActionProxy {
		t.Fatal("actions")
	}
	if !strings.Contains(Notice, "MIT License") || !strings.Contains(Notice, "antifilter") {
		t.Fatal("notice")
	}
	if got := Get(RuBlocked).Hosts(); len(got) != 2 || got[0] != "community.antifilter.download" {
		t.Fatalf("hosts %v", got)
	}
}

// Assemble: the bounds of a Within source, the cleaning, the merge.
func TestAssemble(t *testing.T) {
	srcs := []Source{{Format: routing.FormatAmnezia}, {Format: routing.FormatAmnezia}, {Format: routing.FormatAmnezia, Within: true}}
	parts := []*routing.Content{
		{Domains: []string{"domain:ru", "domain:sberbank.ru", "domain:localhost", "domain:10.in-addr.arpa", "domain:invalid",
			"domain:kvn.invalid", "full:api.kvn.invalid", "domain:example", "domain:home.arpa", "domain:vk.com", "keyword:local"}},
		{CIDRs: []string{"5.8.0.0/16", "1.1.1.1/32", "104.16.1.1/32", "10.0.0.0/8", "192.168.1.0/24", "77.88.0.0/20"}},
		{CIDRs: []string{"5.0.0.0/8", "77.88.0.0/18"}},
	}
	m, st := Assemble(srcs, parts)
	if got := strings.Join(m.Domains, " "); got != "domain:ru domain:vk.com keyword:local" {
		t.Fatalf("domains %s", got)
	}
	if got := strings.Join(m.CIDRs, " "); got != "5.8.0.0/16 77.88.0.0/20" {
		t.Fatalf("cidrs %s", got)
	}
	if st.SpecialNames != 7 || st.SpecialNets != 2 || st.Outside != 2 {
		t.Fatalf("stats %+v", st)
	}
	// A "direct" list never holds a public resolver when compiled.
	c := routing.Compile(&routing.Settings{Mode: routing.ModeExcept, Lists: []routing.List{{ID: "d", Preset: "d", Action: profile.ActionDirect, Enabled: true}}},
		nil, func(routing.List) (*routing.Content, error) { return m, nil })
	if r, _ := c.Check("77.88.8.8"); r.Action != profile.ActionProxy {
		t.Fatalf("a resolver goes %s", r.Action)
	}
	if r, _ := c.Check("77.88.8.9"); r.Action != profile.ActionDirect {
		t.Fatalf("its neighbour goes %s", r.Action)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	m := Merge(&routing.Content{Domains: []string{"domain:ru", "domain:shop.ru", "full:vk.com"}, CIDRs: []string{"5.8.0.0/16"}})
	text := SnapshotText(Get(RuDirect), m, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
	s, err := ParseSnapshot(text)
	if err != nil || s.Date.Day() != 18 || strings.Join(s.Content.Domains, " ") != "domain:ru full:vk.com" || len(s.Content.CIDRs) != 1 {
		t.Fatalf("snapshot %+v %v", s, err)
	}
	if _, err := ParseSnapshot("domain:ru\n"); err == nil {
		t.Fatal("a snapshot without a date")
	}
}

// The order of the catalogue (docs/M5.md, 17.6 and 17.7): a blocked site
// goes through the VPN by its name or its blocked address even when it is
// hosted on a Russian network that ru-direct-ip sends direct; a connection
// without a name to a Russian network goes direct.
func TestPresetPrecedence(t *testing.T) {
	content := map[string]*routing.Content{
		RuBlocked:  {Domains: []string{"domain:blocked-site.org", "domain:blocked.ru"}, CIDRs: []string{"5.8.200.0/24"}},
		RuDirect:   {Domains: []string{"domain:ru"}, CIDRs: []string{"5.8.10.0/24"}},
		RuDirectIP: {CIDRs: []string{"5.8.0.0/16"}},
	}
	s := &routing.Settings{Mode: routing.ModeExcept}
	// Stored in any order: routing.set sorts presets by Rank.
	for _, id := range []string{RuDirectIP, RuDirect, RuBlocked} {
		s.Lists = append(s.Lists, routing.List{ID: id, Preset: id, Action: Get(id).Action, Enabled: true})
	}
	slices.SortStableFunc(s.Lists, func(a, b routing.List) int { return Rank(a.Preset) - Rank(b.Preset) })
	c := routing.Compile(s, nil, func(l routing.List) (*routing.Content, error) { return content[l.Preset], nil })
	for _, x := range []struct {
		name, ip, action, preset string
	}{
		{"www.blocked-site.org", "5.8.1.1", profile.ActionProxy, RuBlocked}, // blocked by name, on a Russian network
		{"blocked.ru", "5.8.10.1", profile.ActionProxy, RuBlocked},          // blocked .ru on a ru-direct network
		{"", "5.8.200.7", profile.ActionProxy, RuBlocked},                   // a blocked address inside Russia
		{"shop.ru", "203.0.113.1", profile.ActionDirect, RuDirect},
		{"", "5.8.10.1", profile.ActionDirect, RuDirect},
		{"", "5.8.1.1", profile.ActionDirect, RuDirectIP},                    // no name, a Russian network
		{"foreign.example.org", "5.8.1.1", profile.ActionDirect, RuDirectIP}, // a name nobody lists, hosted in Russia
		{"foreign.example.org", "198.51.100.1", profile.ActionProxy, ""},
	} {
		r := c.CheckTarget(x.name, netip.MustParseAddr(x.ip))
		if r.Action != x.action || r.Preset != x.preset {
			t.Errorf("%s %s: %s by %q, want %s by %q", x.name, x.ip, r.Action, r.Preset, x.action, x.preset)
		}
	}
}
