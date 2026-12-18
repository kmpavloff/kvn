package routing

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"kvn/core/profile"
)

const (
	fileA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fileB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fileC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func files(m map[string]*Content) FileFunc {
	return func(id string) (*Content, error) {
		if c, ok := m[id]; ok {
			return c, nil
		}
		return nil, ErrFileMissing
	}
}

// rulesOf renders compiled rules as "action:domains|cidrs@via/list".
func rulesOf(c *Compiled) string {
	var out []string
	for i, r := range c.Routing.Rules {
		out = append(out, r.Action+":"+strings.Join(r.Domains, ",")+"|"+strings.Join(r.CIDRs, ",")+"@"+c.Origins[i].Via+"/"+c.Origins[i].List)
	}
	return strings.Join(out, " ")
}

func TestCompileLayers(t *testing.T) {
	fs := files(map[string]*Content{
		fileA: {Domains: []string{"domain:ru"}, CIDRs: []string{"198.51.100.0/24"}},
		fileB: {Domains: []string{"domain:blocked.example"}},
	})
	dev := &Settings{Mode: ModeExcept,
		Rules: []Rule{
			{Entry: "bank.example.ru", Action: profile.ActionProxy},
			{Entry: "192.0.2.0/24", Action: profile.ActionProxy},
			{Entry: "Пример.рф", Action: profile.ActionDirect},
			{Entry: "full:a.example.com", Action: profile.ActionProxy},
		},
		Lists: []List{
			{ID: "ru", Name: "Russian sites", File: fileA, Action: profile.ActionDirect, Enabled: true},
			{ID: "off", File: fileB, Action: profile.ActionProxy, Enabled: false},
			{ID: "gone", File: fileC, Action: profile.ActionProxy, Enabled: true},
		}}
	net := &Network{Mode: ModeOnly, Lists: []NetworkList{
		{ID: "work", Name: "Work", Action: profile.ActionProxy, Domains: []string{"domain:work.example"}, CIDRs: []string{"203.0.113.0/24"}},
		{ID: "broken", Action: profile.ActionDirect, Error: "download failed"},
	}}
	c := Compile(dev, net, fs)
	want := "proxy:domain:bank.example.ru|192.0.2.0/24@device_rule/ " +
		"direct:domain:xn--e1afmkfd.xn--p1ai|@device_rule/ " +
		"proxy:full:a.example.com|@device_rule/ " +
		"direct:domain:ru|198.51.100.0/24@device_list/ru " +
		"proxy:domain:work.example|203.0.113.0/24@network_list/work"
	if got := rulesOf(c); got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}
	// The device's mode wins over the network's.
	if c.ModeEffective != ModeExcept || c.Routing.DefaultAction() != profile.ActionProxy || !c.Routing.LANBypass() {
		t.Fatalf("mode %s default %s", c.ModeEffective, c.Routing.DefaultAction())
	}
	if c.Totals.Domains != 5 || c.Totals.CIDRs != 3 {
		t.Fatalf("totals %+v", c.Totals)
	}
	ls := c.Lists
	if len(ls) != 3 || !ls[0].Active || ls[0].Domains != 1 || ls[0].CIDRs != 1 || ls[1].Active || ls[1].Error != "" ||
		ls[2].Active || ls[2].Error == "" {
		t.Fatalf("list states %+v", ls)
	}
	if n := c.NetworkLists; len(n) != 2 || !n[0].Active || n[1].Active || n[1].Error != "download failed" {
		t.Fatalf("network list states %+v", n)
	}
	if !c.Direct() {
		t.Fatal("Direct")
	}
	// The compiled set is a valid profile section.
	p := &profile.Profile{Version: profile.Version, Servers: []profile.Server{{Protocol: profile.ProtocolAmneziaWG}}, Routing: c.Routing}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCompileModes(t *testing.T) {
	fs := files(map[string]*Content{fileA: {Domains: []string{"domain:ru"}}})
	dev := func(mode string) *Settings {
		return &Settings{Mode: mode, Rules: []Rule{{Entry: "example.com", Action: profile.ActionProxy}},
			Lists: []List{{ID: "a", File: fileA, Action: profile.ActionDirect, Enabled: true}}}
	}
	netOnly := &Network{Mode: ModeOnly}
	for _, c := range []struct {
		name     string
		dev      string
		net      *Network
		eff, def string
		rules    int
	}{
		{"all", ModeAll, netOnly, ModeAll, profile.ActionProxy, 0},
		{"except", ModeExcept, nil, ModeExcept, profile.ActionProxy, 2},
		{"only", ModeOnly, nil, ModeOnly, profile.ActionDirect, 2},
		{"network without a record", ModeNetwork, nil, ModeAll, profile.ActionProxy, 0},
		{"network without a mode", ModeNetwork, &Network{}, ModeAll, profile.ActionProxy, 0},
		{"network only", ModeNetwork, netOnly, ModeOnly, profile.ActionDirect, 2},
		{"network except", "", &Network{Mode: ModeExcept}, ModeExcept, profile.ActionProxy, 2},
		{"network all", ModeNetwork, &Network{Mode: ModeAll}, ModeAll, profile.ActionProxy, 0},
	} {
		got := Compile(dev(c.dev), c.net, fs)
		if got.ModeEffective != c.eff || got.Routing.DefaultAction() != c.def || len(got.Routing.Rules) != c.rules {
			t.Errorf("%s: mode %s default %s rules %d", c.name, got.ModeEffective, got.Routing.DefaultAction(), len(got.Routing.Rules))
		}
		// "All through the VPN" is exactly M2.
		if c.eff == ModeAll && (got.Routing.Split() || got.Direct()) {
			t.Errorf("%s: split %+v", c.name, got.Routing)
		}
	}
	if Compile(nil, nil, nil).Routing.Split() {
		t.Fatal("no settings: split")
	}
}

// A list that would take the compiled set over a limit of the format is
// left out as a whole (not truncated), with the reason.
func TestCompileLimits(t *testing.T) {
	big := &Content{}
	for i := range profile.MaxDomains - 10 {
		big.Domains = append(big.Domains, "domain:d"+strconv.Itoa(i)+".example.com")
	}
	small := &Content{Domains: []string{"domain:a.example", "domain:b.example", "domain:c.example", "domain:d.example",
		"domain:e.example", "domain:f.example", "domain:g.example", "domain:h.example", "domain:i.example", "domain:j.example", "domain:k.example"}}
	fs := files(map[string]*Content{fileA: big, fileB: small, fileC: {Domains: []string{"domain:z.example"}}})
	c := Compile(&Settings{Mode: ModeExcept, Lists: []List{
		{ID: "big", File: fileA, Action: profile.ActionDirect, Enabled: true},
		{ID: "small", File: fileB, Action: profile.ActionDirect, Enabled: true},
		{ID: "tiny", File: fileC, Action: profile.ActionDirect, Enabled: true},
	}}, nil, fs)
	if !c.Lists[0].Active || c.Lists[1].Active || !strings.HasPrefix(c.Lists[1].Error, "limit_exceeded") || !c.Lists[2].Active {
		t.Fatalf("lists %+v", c.Lists)
	}
	if c.Totals.Domains != profile.MaxDomains-9 || len(c.Routing.Rules) != 2 {
		t.Fatalf("totals %+v, %d rules", c.Totals, len(c.Routing.Rules))
	}
}

func TestSettingsValidate(t *testing.T) {
	good := func() *Settings {
		return &Settings{Mode: ModeOnly, Rules: []Rule{{Entry: "example.com", Action: profile.ActionProxy}},
			Lists: []List{{ID: "x", Name: "X", File: fileA, Action: profile.ActionDirect, Enabled: true}}}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	var le *LimitError
	for name, c := range map[string]struct {
		mut   func(s *Settings)
		limit bool
	}{
		"mode":         {func(s *Settings) { s.Mode = "some" }, false},
		"block action": {func(s *Settings) { s.Rules[0].Action = profile.ActionBlock }, false},
		"bad entry":    {func(s *Settings) { s.Rules[0].Entry = "geosite:ru" }, false},
		"list action":  {func(s *Settings) { s.Lists[0].Action = "" }, false},
		"no id":        {func(s *Settings) { s.Lists[0].ID = "" }, false},
		"dup id":       {func(s *Settings) { s.Lists = append(s.Lists, s.Lists[0]) }, false},
		"no file":      {func(s *Settings) { s.Lists[0].File = "" }, false},
		"bad file":     {func(s *Settings) { s.Lists[0].File = "../../etc/passwd" }, false},
		"preset":       {func(s *Settings) { s.Lists[0].File, s.Lists[0].Preset = "", "ru-direct" }, false},
		"url":          {func(s *Settings) { s.Lists[0].File, s.Lists[0].URL = "", "https://lists.example/x.txt" }, false},
		"rules":        {func(s *Settings) { s.Rules = make([]Rule, MaxRules+1) }, true},
		"lists": {func(s *Settings) {
			for i := range MaxLists {
				s.Lists = append(s.Lists, List{ID: "l" + strconv.Itoa(i), File: fileB, Action: profile.ActionProxy})
			}
		}, true},
		"regexps": {func(s *Settings) {
			for i := range profile.MaxRegexps + 1 {
				s.Rules = append(s.Rules, Rule{Entry: "regexp:^r" + strconv.Itoa(i), Action: profile.ActionDirect})
			}
		}, true},
	} {
		s := good()
		c.mut(s)
		err := s.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if errors.As(err, &le) != c.limit {
			t.Errorf("%s: limit error %v: %v", name, c.limit, err)
		}
	}
	s := &Settings{}
	s.Normalize()
	if s.Mode != ModeNetwork || s.Version != SettingsVersion || s.Validate() != nil {
		t.Fatalf("normalized %+v", s)
	}
}
