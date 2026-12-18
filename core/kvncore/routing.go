package kvncore

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"kvn/core/client"
	"kvn/core/internal/callapi"
	"kvn/core/internal/netrouting"
	"kvn/core/internal/vpnhost"
	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/fetch"
	"kvn/core/routing/presets"
	"kvn/internal/model"
)

// Split tunnelling by address (docs/M5.md, 12.1): routing.get, routing.set,
// routing.parse, routing.export, routing.check and the event
// routing.changed; presets and lists by URL with their downloads
// (lists.go): routing.presets, routing.update, the events
// routing.updating and routing.updated. The settings are each access's
// own (client/routing.go) and never leave the device; nothing here logs
// entries or URLs. Per app (Android, 10.1): routing.apps_get,
// routing.apps_set and the event routing.apps_changed, one setting for
// the device (client/apps.go).

// Error codes of the routing methods.
const (
	// CodeLimitExceeded: a size limit of docs/M5.md 6.3 (entries, lists,
	// domains, networks, keyword or regexp entries, file size).
	CodeLimitExceeded = "limit_exceeded"
	// CodeListInvalid: a list is in no format the core reads (more than
	// half of its lines do not parse) or has no entries.
	CodeListInvalid = "list_invalid"
	// CodeAppsEmpty: routing.apps_set with the mode "only" and no app
	// (the VPN would carry nothing).
	CodeAppsEmpty = "apps_empty"
	// CodeURLRefused: a list's URL is not allowed (not https, a private or
	// local host, longer than 512 bytes); as a list's update error, also a
	// redirect that is not allowed.
	CodeURLRefused = fetch.CodeRefused
	// CodeFetchFailed: a list's download failed (a list's update error).
	CodeFetchFailed = fetch.CodeFailed
)

// appsSetReq is routing.apps_set: absent fields keep their value.
type appsSetReq struct {
	Mode     *string   `json:"mode,omitempty"`
	Packages *[]string `json:"packages,omitempty"`
}

// appsInfo is the result of routing.apps_get and routing.apps_set.
type appsInfo struct {
	Mode     string   `json:"mode"`
	Packages []string `json:"packages"`
	Limits   struct {
		Packages int `json:"packages"`
	} `json:"limits"`
}

func newAppsInfo(s *client.Apps) *appsInfo {
	out := &appsInfo{Mode: s.Mode, Packages: s.Packages}
	out.Limits.Packages = client.MaxApps
	return out
}

type routingReq struct {
	ID string `json:"id,omitempty"`
}

// routingListReq is a list in routing.set: an existing file (file), a new
// import (text, format), a preset (preset) or a list by URL (url,
// format).
type routingListReq struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Action  string `json:"action,omitempty"`
	Enabled bool   `json:"enabled"`
	File    string `json:"file,omitempty"`
	Text    string `json:"text,omitempty"`
	Preset  string `json:"preset,omitempty"`
	URL     string `json:"url,omitempty"`
	Format  string `json:"format,omitempty"`
}

type routingSetReq struct {
	ID    string            `json:"id,omitempty"`
	Mode  *string           `json:"mode,omitempty"`
	Rules *[]routing.Rule   `json:"rules,omitempty"`
	Lists *[]routingListReq `json:"lists,omitempty"`
}

type routingParseReq struct {
	Text   string `json:"text"`
	Format string `json:"format,omitempty"`
}

type routingCheckReq struct {
	ID    string `json:"id,omitempty"`
	Query string `json:"query"`
}

// routingList is a device list in routing.get.
type routingList struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"` // "file", "preset" or "url"
	File    string `json:"file,omitempty"`
	Preset  string `json:"preset,omitempty"`
	URL     string `json:"url,omitempty"`
	Format  string `json:"format,omitempty"`
	Domains int    `json:"domains"`
	CIDRs   int    `json:"cidrs"`
	Active  bool   `json:"active"`
	// Error is why an enabled list does not apply (a routing.List* code),
	// ErrorMessage the same in English, Limit the limit it exceeds.
	Error        string         `json:"error,omitempty"`
	ErrorMessage string         `json:"error_message,omitempty"`
	Limit        *callapi.Limit `json:"limit,omitempty"`
	// Presets and lists by URL: when the content in use was current
	// (the last successful download, or the snapshot's date), whether it
	// is the app's snapshot, stale (not updated for 14 days), a download
	// running now, and the last update's failure (the copy stays).
	UpdatedAt   *time.Time          `json:"updated_at,omitempty"`
	Snapshot    bool                `json:"snapshot,omitempty"`
	Stale       bool                `json:"stale,omitempty"`
	Loading     bool                `json:"loading,omitempty"`
	UpdateError *client.ListFailure `json:"update_error,omitempty"`
}

// netList is a list of the network's rules in routing.get (read
// only on the device).
type netList struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Action string `json:"action"`
	// Source: "preset", "url" or "inline".
	Source string `json:"source"`
	Preset string `json:"preset,omitempty"`
	// Host is a list by URL's host (the URL itself stays out of the
	// screen and diagnostics), Format its format.
	Host   string `json:"host,omitempty"`
	Format string `json:"format,omitempty"`
	// Entries are an inline list's entries as a person writes them.
	Entries []string `json:"entries,omitempty"`
	Domains int      `json:"domains"`
	CIDRs   int      `json:"cidrs"`
	Active  bool     `json:"active"`
	// Error, ErrorMessage, Limit and the download state: as for the
	// device's lists (routingList); also url_refused and unsupported.
	Error        string              `json:"error,omitempty"`
	ErrorMessage string              `json:"error_message,omitempty"`
	Limit        *callapi.Limit      `json:"limit,omitempty"`
	UpdatedAt    *time.Time          `json:"updated_at,omitempty"`
	Snapshot     bool                `json:"snapshot,omitempty"`
	Stale        bool                `json:"stale,omitempty"`
	Loading      bool                `json:"loading,omitempty"`
	UpdateError  *client.ListFailure `json:"update_error,omitempty"`
}

// netRules is the network's rules in routing.get.
type netRules struct {
	// Mode is the network's default mode ("" when it sets none).
	Mode      string    `json:"mode"`
	UpdatedAt time.Time `json:"updated_at"`
	Lists     []netList `json:"lists"`
}

// routingInfo is the result of routing.get and routing.set.
type routingInfo struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	ModeEffective string `json:"mode_effective"`
	// Network: the network's rules (docs/M5.md, 4); null while there are
	// none. NetworkUnreadable: the network has rules this version cannot
	// read (they do not apply).
	Network           *netRules `json:"network"`
	NetworkUnreadable bool      `json:"network_unreadable,omitempty"`
	Device            struct {
		Rules []routing.Rule `json:"rules"`
		Lists []routingList  `json:"lists"`
	} `json:"device"`
	// Presets is the app's catalogue (routing.presets, without the
	// notice).
	Presets []presetInfo   `json:"presets"`
	Totals  profile.Counts `json:"totals"`
	Limits  routing.Limits `json:"limits"`
	// Direct: some traffic other than the local network goes direct (the
	// status and the notification say so).
	Direct bool `json:"direct"`
	// Actions: whether a rule in force sends something through the VPN
	// (proxy) or direct; the screen hints when a mode has nothing to do.
	Actions struct {
		Proxy  bool `json:"proxy"`
		Direct bool `json:"direct"`
	} `json:"actions"`
	// Summary is what diagnostics may show: the modes and counts, no
	// entries.
	Summary routingSummary `json:"summary"`
}

type routingSummary struct {
	Mode          string `json:"mode"`
	ModeEffective string `json:"mode_effective"`
	Rules         int    `json:"rules"`
	Lists         int    `json:"lists"`
	ListsActive   int    `json:"lists_active"`
	Domains       int    `json:"domains"`
	CIDRs         int    `json:"cidrs"`
	// Presets are the enabled presets' IDs, ListHosts the hosts of the
	// enabled lists by URL (docs/M5.md, 13.1: sources, not entries).
	Presets   []string `json:"presets"`
	ListHosts []string `json:"list_hosts"`
	// The network's rules: its mode, how many lists, its presets and the
	// hosts of its lists by URL.
	NetworkMode      string   `json:"network_mode"`
	NetworkLists     int      `json:"network_lists"`
	NetworkPresets   []string `json:"network_presets"`
	NetworkListHosts []string `json:"network_list_hosts"`
}

func (c *Core) registerRouting() {
	d := c.d
	d.Register("routing.get", method(c, func(ctx context.Context, r *routingReq) (any, error) {
		cl, id, _, err := c.access(r.ID)
		if err != nil {
			return nil, err
		}
		return c.routingInfo(cl, id)
	}))
	d.Register("routing.set", method(c, func(ctx context.Context, r *routingSetReq) (any, error) {
		cl, id, _, err := c.access(r.ID)
		if err != nil {
			return nil, err
		}
		if err := c.setRouting(cl, r); err != nil {
			return nil, err
		}
		c.d.Emit("routing.changed", map[string]string{"id": id})
		c.routingChanged(id, cl)
		info, err := c.routingInfo(cl, id)
		if err == nil {
			c.fetchNew(cl, id, info)
		}
		return info, err
	}))
	d.Register("routing.parse", method(c, func(ctx context.Context, r *routingParseReq) (any, error) {
		p, err := routing.Parse(r.Text, r.Format)
		if err != nil {
			return nil, err
		}
		samples := append([]string{}, p.Domains[:min(len(p.Domains), 10)]...)
		samples = append(samples, p.CIDRs[:min(len(p.CIDRs), 10-len(samples))]...)
		cnt := p.Counts()
		return map[string]any{"format": p.Format, "domains": len(p.Domains), "cidrs": len(p.CIDRs), "keywords": cnt.Keywords,
			"regexps": cnt.Regexps, "skipped": p.Skipped, "includes": p.Includes, "samples": samples}, nil
	}))
	d.Register("routing.export", method(c, func(ctx context.Context, r *routingReq) (any, error) {
		cl, _, _, err := c.access(r.ID)
		if err != nil {
			return nil, err
		}
		s, err := cl.Routing()
		if err != nil {
			return nil, err
		}
		return map[string]string{"text": exportRules(s.Rules)}, nil
	}))
	d.Register("routing.check", method(c, func(ctx context.Context, r *routingCheckReq) (any, error) {
		cl, _, _, err := c.access(r.ID)
		if err != nil {
			return nil, err
		}
		comp, err := cl.CompiledRouting()
		if err != nil {
			return nil, err
		}
		res, err := comp.Check(r.Query)
		if err != nil {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "query: %v", err)
		}
		return res, nil
	}))

	// Per app (Android, docs/M5.md 10.1): one setting for the device. The
	// core only keeps it; the platform reads it whenever it builds its TUN
	// and on routing.apps_changed builds a new one. Nothing logs packages.
	d.Register("routing.apps_get", method(c, func(ctx context.Context, _ *struct{}) (any, error) {
		s, err := c.accesses.Apps()
		if err != nil {
			return nil, err
		}
		return newAppsInfo(s), nil
	}))
	d.Register("routing.apps_set", method(c, func(ctx context.Context, r *appsSetReq) (any, error) {
		cur, err := c.accesses.Apps()
		if err != nil {
			cur = client.DefaultApps() // a damaged file is replaced by an explicit save
		}
		next := *cur
		if r.Mode != nil {
			next.Mode = *r.Mode
		}
		if r.Packages != nil {
			next.Packages = append([]string{}, *r.Packages...)
		}
		next.Normalize()
		if err := next.Validate(); err != nil {
			if errors.Is(err, client.ErrAppsEmpty) || errors.As(err, new(*profile.LimitError)) {
				return nil, err
			}
			return nil, callapi.Errorf(callapi.CodeBadRequest, "%v", err)
		}
		if err := c.accesses.SetApps(&next); err != nil {
			return nil, err
		}
		c.d.Emit("routing.apps_changed", map[string]string{"mode": next.Mode})
		return newAppsInfo(&next), nil
	}))
}

func (c *Core) routingInfo(cl *client.Client, id string) (*routingInfo, error) {
	s, err := cl.Routing()
	if err != nil {
		return nil, err
	}
	// A state file that cannot be read gives no network layer (the
	// profile screens report it).
	nr, net := &client.NetworkRules{}, (*routing.Network)(nil)
	if r, n, err := cl.Network(); err == nil {
		nr, net = r, n
	}
	comp := routing.Compile(s, net, cl.Content)
	out := &routingInfo{ID: id, Mode: comp.Mode, ModeEffective: comp.ModeEffective, Totals: comp.Totals,
		Limits: routing.AllLimits, Direct: comp.Direct(), Presets: catalogue()}
	for _, r := range comp.Routing.Rules {
		switch r.Action {
		case profile.ActionProxy:
			out.Actions.Proxy = true
		case profile.ActionDirect:
			out.Actions.Direct = true
		}
	}
	out.Device.Rules = s.Rules
	out.Device.Lists = []routingList{}
	active := 0
	sum := routingSummary{Mode: comp.Mode, ModeEffective: comp.ModeEffective, Rules: len(s.Rules), Lists: len(s.Lists),
		Domains: comp.Totals.Domains, CIDRs: comp.Totals.CIDRs, Presets: []string{}, ListHosts: []string{}}
	for i, l := range s.Lists {
		rl := routingList{ID: l.ID, Name: l.Name, Action: l.Action, Enabled: l.Enabled, Source: l.Source(), File: l.File,
			Preset: l.Preset, URL: l.URL, Format: l.Format}
		if i < len(comp.Lists) {
			st := comp.Lists[i]
			rl.Domains, rl.CIDRs, rl.Active, rl.Error, rl.ErrorMessage = st.Domains, st.CIDRs, st.Active, st.Code, st.Error
			if st.Limit != nil {
				w, v, m := st.Limit.LimitInfo()
				rl.Limit = &callapi.Limit{What: w, Value: v, Max: m}
			}
			if st.Active {
				active++
			}
		}
		if l.Source() != routing.SourceFile {
			info := c.accesses.ListInfo(cl, l)
			if !info.UpdatedAt.IsZero() {
				at := info.UpdatedAt.UTC()
				rl.UpdatedAt = &at
			}
			rl.Snapshot, rl.Stale, rl.Loading, rl.UpdateError = info.Snapshot, info.Stale, info.Loading, info.Failure
		}
		if l.Enabled {
			switch l.Source() {
			case routing.SourcePreset:
				sum.Presets = append(sum.Presets, l.Preset)
			case routing.SourceURL:
				if u, err := url.Parse(l.URL); err == nil {
					sum.ListHosts = append(sum.ListHosts, u.Hostname())
				}
			}
		}
		out.Device.Lists = append(out.Device.Lists, rl)
	}
	sum.ListsActive = active
	sum.NetworkPresets, sum.NetworkListHosts = []string{}, []string{}
	out.NetworkUnreadable = nr.Unreadable
	if nr.Rules != nil {
		ni := &netRules{Mode: nr.Rules.Mode, UpdatedAt: nr.UpdatedAt, Lists: []netList{}}
		sum.NetworkMode = nr.Rules.Mode
		for i, l := range client.NetworkListsOrdered(nr.Rules) {
			nl := netList{ID: l.ID, Name: l.Name, Action: l.Action, Source: l.Source(), Preset: l.Preset, Format: l.Format}
			switch nl.Source {
			case model.RoutingSourceURL:
				if u, err := url.Parse(l.URL); err == nil {
					nl.Host = u.Hostname()
					sum.NetworkListHosts = append(sum.NetworkListHosts, nl.Host)
				}
			case model.RoutingSourcePreset:
				sum.NetworkPresets = append(sum.NetworkPresets, l.Preset)
			case model.RoutingSourceInline:
				nl.Entries = netrouting.DisplayEntries(l.Domains, l.CIDRs)
			}
			if i < len(comp.NetworkLists) {
				st := comp.NetworkLists[i]
				nl.Domains, nl.CIDRs, nl.Active, nl.Error, nl.ErrorMessage = st.Domains, st.CIDRs, st.Active, st.Code, st.Error
				if st.Limit != nil {
					w, v, m := st.Limit.LimitInfo()
					nl.Limit = &callapi.Limit{What: w, Value: v, Max: m}
				}
			}
			if nl.Source != model.RoutingSourceInline {
				info := c.accesses.NetworkListInfo(cl, l)
				if !info.UpdatedAt.IsZero() {
					at := info.UpdatedAt.UTC()
					nl.UpdatedAt = &at
				}
				nl.Snapshot, nl.Stale, nl.Loading, nl.UpdateError = info.Snapshot, info.Stale, info.Loading, info.Failure
			}
			ni.Lists = append(ni.Lists, nl)
		}
		sum.NetworkLists = len(ni.Lists)
		out.Network = ni
	}
	out.Summary = sum
	return out, nil
}

// setRouting applies routing.set: absent fields keep their value; new
// list texts are parsed and stored; the result must be valid and every
// enabled list must fit the limits (limit_exceeded), or nothing changes.
func (c *Core) setRouting(cl *client.Client, r *routingSetReq) error {
	cur, err := cl.Routing()
	if err != nil {
		cur = routing.DefaultSettings() // a damaged file is replaced by an explicit save
	}
	next := *cur
	if r.Mode != nil {
		next.Mode = *r.Mode
	}
	if r.Rules != nil {
		next.Rules = append([]routing.Rule{}, *r.Rules...)
	}
	type pending struct {
		text   string
		parsed *routing.Parsed
	}
	var imports []pending
	if r.Lists != nil {
		if len(*r.Lists) > routing.MaxLists {
			return &routing.LimitError{What: "lists", N: len(*r.Lists), Max: routing.MaxLists, Key: profile.LimitLists}
		}
		next.Lists = []routing.List{}
		for i, l := range *r.Lists {
			nl := routing.List{ID: l.ID, Name: strings.TrimSpace(l.Name), Action: l.Action, Enabled: l.Enabled, File: l.File}
			sources := 0
			for _, v := range []string{l.File, l.Text, l.Preset, l.URL} {
				if v != "" {
					sources++
				}
			}
			switch {
			case sources != 1:
				return callapi.Errorf(callapi.CodeBadRequest, "list %d: needs exactly one of file, text, preset and url", i+1)
			case l.Format != "" && l.Text == "" && l.URL == "":
				return callapi.Errorf(callapi.CodeBadRequest, "list %d: a format is for text or url", i+1)
			case l.Text != "":
				p, err := routing.Parse(l.Text, l.Format)
				if err != nil {
					return err
				}
				imports = append(imports, pending{l.Text, p})
				nl.File = "" // set when stored
			case l.Preset != "":
				p := presets.Get(l.Preset)
				if p == nil {
					return callapi.Errorf(callapi.CodeBadRequest, "list %d: no preset %q in this version", i+1, l.Preset)
				}
				if nl.ID == "" {
					nl.ID = p.ID
				}
				if nl.Action == "" {
					nl.Action = p.Action
				}
				if nl.Action != p.Action {
					return callapi.Errorf(callapi.CodeBadRequest, "list %d: the preset's action is %s", i+1, p.Action)
				}
				nl.Preset = p.ID
			case l.URL != "":
				nl.URL = strings.TrimSpace(l.URL)
				if err := routing.CheckListURL(nl.URL); err != nil {
					return callapi.Errorf(CodeURLRefused, "list %d: %v", i+1, err)
				}
				if l.Format != routing.FormatAuto {
					nl.Format = l.Format
				}
				if nl.Name == "" {
					u, _ := url.Parse(nl.URL)
					nl.Name = u.Hostname()
				}
			case !cl.HasList(l.File):
				return callapi.Errorf(callapi.CodeBadRequest, "list %d: no stored file %q (import it with text)", i+1, l.File)
			}
			next.Lists = append(next.Lists, nl)
		}
		// Presets after the device's own lists, in the catalogue's order
		// (docs/M5.md, 17.6): a blocked site in .ru goes through the VPN
		// although ru-direct sends .ru direct.
		slices.SortStableFunc(next.Lists, func(a, b routing.List) int {
			ra, rb := -1, -1
			if a.Preset != "" {
				ra = presets.Rank(a.Preset)
			}
			if b.Preset != "" {
				rb = presets.Rank(b.Preset)
			}
			return ra - rb
		})
	}
	next.Normalize()
	// Validate with placeholders for the files about to be stored.
	check := next
	check.Lists = append([]routing.List{}, next.Lists...)
	for i := range check.Lists {
		if check.Lists[i].Source() == routing.SourceFile && check.Lists[i].File == "" {
			check.Lists[i].File = strings.Repeat("0", 64)
		}
	}
	if err := check.Validate(); err != nil {
		if _, ok := err.(*routing.LimitError); ok {
			return err
		}
		if errors.Is(err, routing.ErrURLRefused) {
			return callapi.Errorf(CodeURLRefused, "%v", err)
		}
		return callapi.Errorf(callapi.CodeBadRequest, "%v", err)
	}
	return c.accesses.WithLists(func() error {
		k := 0
		for i := range next.Lists {
			if next.Lists[i].Source() != routing.SourceFile || next.Lists[i].File != "" {
				continue
			}
			fid, err := cl.SaveList(imports[k].text, imports[k].parsed)
			if err != nil {
				return err
			}
			next.Lists[i].File = fid
			k++
		}
		// Every enabled list must fit: nothing is left out silently.
		var cnt profile.Counts
		for _, rule := range next.Rules {
			if e, err := routing.ParseEntry(rule.Entry); err == nil {
				cnt.Add(nonEmpty(e.Domain), nonEmpty(e.CIDR))
			}
		}
		for _, l := range next.Lists {
			if !l.Enabled {
				continue
			}
			content, err := cl.Content(l)
			switch {
			case err == nil:
				cnt.Add(content.Domains, content.CIDRs)
			case l.Source() == routing.SourceFile:
				return callapi.Errorf(callapi.CodeBadRequest, "list %q: stored file cannot be read", l.ID)
			}
			// A list not downloaded yet is checked when it is (it is
			// then left out as a whole if it does not fit).
		}
		if err := cnt.Check(); err != nil {
			return err
		}
		return cl.SetRouting(&next)
	})
}

// routingChanged gives a VPN of this core running access id its new
// profile; the host restarts the engine in the same TUN when only the
// rules changed (no vpn.server event).
func (c *Core) routingChanged(id string, cl *client.Client) {
	if id != c.runningAccess() || c.vpn.RunningWith(vpnhost.SourceEnrolled) == nil {
		return
	}
	if p, err := cl.EngineProfile(); err == nil {
		c.vpn.UpdateProfile(p)
	}
}

// exportRules writes "my sites" as a domains/networks list (one entry per
// line), with a comment before each run of entries with one action.
func exportRules(rules []routing.Rule) string {
	var b strings.Builder
	b.WriteString("# kvn: my sites\n")
	last := ""
	for _, r := range rules {
		if r.Action != last {
			b.WriteString("# " + r.Action + "\n")
			last = r.Action
		}
		b.WriteString(r.Entry + "\n")
	}
	return b.String()
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
