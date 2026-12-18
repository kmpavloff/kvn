package kvncore

import (
	"context"
	"errors"
	"strings"

	"kvn/core/client"
	"kvn/core/internal/callapi"
	"kvn/core/internal/vpnhost"
	"kvn/core/profile"
	"kvn/core/routing"
)

// Split tunnelling by address (docs/M5.md, 12.1): routing.get, routing.set,
// routing.parse, routing.export, routing.check and the event
// routing.changed. The settings are each access's own (client/routing.go)
// and never leave the device; nothing here logs entries. Per app
// (Android, 10.1): routing.apps_get, routing.apps_set and the event
// routing.apps_changed, one setting for the device (client/apps.go).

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

// routingListReq is a list in routing.set: an existing file (file), or a
// new import (text, format).
type routingListReq struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
	File    string `json:"file,omitempty"`
	Text    string `json:"text,omitempty"`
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
	Source  string `json:"source"` // "file" (presets and links: later)
	File    string `json:"file,omitempty"`
	Domains int    `json:"domains"`
	CIDRs   int    `json:"cidrs"`
	Active  bool   `json:"active"`
	Error   string `json:"error,omitempty"`
}

// routingInfo is the result of routing.get and routing.set.
type routingInfo struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	ModeEffective string `json:"mode_effective"`
	// Network: the network's rules (M5.4); null while there are none.
	Network *struct{} `json:"network"`
	Device  struct {
		Rules []routing.Rule `json:"rules"`
		Lists []routingList  `json:"lists"`
	} `json:"device"`
	Totals profile.Counts `json:"totals"`
	Limits routing.Limits `json:"limits"`
	// Direct: some traffic other than the local network goes direct (the
	// status and the notification say so).
	Direct bool `json:"direct"`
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
		return c.routingInfo(cl, id)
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
		comp, err := cl.CompiledRouting(nil)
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
	comp := routing.Compile(s, nil, cl.List)
	out := &routingInfo{ID: id, Mode: comp.Mode, ModeEffective: comp.ModeEffective, Totals: comp.Totals,
		Limits: routing.AllLimits, Direct: comp.Direct()}
	out.Device.Rules = s.Rules
	out.Device.Lists = []routingList{}
	active := 0
	for i, l := range s.Lists {
		rl := routingList{ID: l.ID, Name: l.Name, Action: l.Action, Enabled: l.Enabled, Source: "file", File: l.File}
		if i < len(comp.Lists) {
			st := comp.Lists[i]
			rl.Domains, rl.CIDRs, rl.Active, rl.Error = st.Domains, st.CIDRs, st.Active, st.Error
			if st.Active {
				active++
			}
		}
		out.Device.Lists = append(out.Device.Lists, rl)
	}
	out.Summary = routingSummary{Mode: comp.Mode, ModeEffective: comp.ModeEffective, Rules: len(s.Rules), Lists: len(s.Lists),
		ListsActive: active, Domains: comp.Totals.Domains, CIDRs: comp.Totals.CIDRs}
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
			return &routing.LimitError{What: "lists", N: len(*r.Lists), Max: routing.MaxLists}
		}
		next.Lists = []routing.List{}
		for i, l := range *r.Lists {
			nl := routing.List{ID: l.ID, Name: strings.TrimSpace(l.Name), Action: l.Action, Enabled: l.Enabled, File: l.File}
			switch {
			case l.Text != "" && l.File != "":
				return callapi.Errorf(callapi.CodeBadRequest, "list %d: text and file together", i+1)
			case l.Text != "":
				p, err := routing.Parse(l.Text, l.Format)
				if err != nil {
					return err
				}
				imports = append(imports, pending{l.Text, p})
				nl.File = "" // set when stored
			case !cl.HasList(l.File):
				return callapi.Errorf(callapi.CodeBadRequest, "list %d: no stored file %q (import it with text)", i+1, l.File)
			}
			next.Lists = append(next.Lists, nl)
		}
	}
	next.Normalize()
	// Validate with placeholders for the files about to be stored.
	check := next
	check.Lists = append([]routing.List{}, next.Lists...)
	for i := range check.Lists {
		if check.Lists[i].File == "" {
			check.Lists[i].File = strings.Repeat("0", 64)
		}
	}
	if err := check.Validate(); err != nil {
		if _, ok := err.(*routing.LimitError); ok {
			return err
		}
		return callapi.Errorf(callapi.CodeBadRequest, "%v", err)
	}
	return c.accesses.WithLists(func() error {
		k := 0
		for i := range next.Lists {
			if next.Lists[i].File != "" {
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
			content, err := cl.List(l.File)
			if err != nil {
				return callapi.Errorf(callapi.CodeBadRequest, "list %q: stored file cannot be read", l.ID)
			}
			cnt.Add(content.Domains, content.CIDRs)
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
