// Package netrouting reads what an admin writes for the network's split
// tunnelling rules (the routing record, docs/M5.md 4) with the device's
// own syntax (kvn/core/routing): entries as a person types them (IDN to
// punycode), imported files in every list format, list URLs by the
// devices' download rules, presets of this version's catalogue. It also
// writes entries back as a person reads them. The app core
// (cluster.routing_*) and the full CLI (core/cmd/kvn, "kvn routing")
// share it; the record itself is checked by kvn/internal/model.
package netrouting

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/idna"

	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/presets"
	"kvn/internal/model"
)

// ErrSpecial: an entry for a special-use name or network, which no list
// may route (devices drop it, docs/M5.md 17.7).
var ErrSpecial = errors.New("a special-use name or network (local, reserved, documentation): lists never route it")

// ParseEntry reads one entry as typed: a name ("example.com", "*.", "."
// prefixes, "full:", "keyword:", "regexp:", IDN), a URL (its host), an
// address or a network; special-use ones are refused. Errors do not repeat
// the entry.
func ParseEntry(s string) (domain, cidr string, err error) {
	e, err := routing.ParseEntry(s)
	if err != nil {
		return "", "", err
	}
	c := &routing.Content{}
	if e.Domain != "" {
		c.Domains = []string{e.Domain}
	} else {
		c.CIDRs = []string{e.CIDR}
	}
	if cl, _ := routing.CleanDownloaded(c, nil); len(cl.Domains)+len(cl.CIDRs) == 0 {
		return "", "", ErrSpecial
	}
	return e.Domain, e.CIDR, nil
}

// ParseList reads an imported file (format "" or "auto" to detect it)
// into entries, without special-use names and networks; skipped counts
// the lines that did not parse and the special-use entries left out.
func ParseList(text, format string) (domains, cidrs []string, skipped int, err error) {
	p, err := routing.Parse(text, format)
	if err != nil {
		return nil, nil, 0, err
	}
	c, st := routing.CleanDownloaded(&routing.Content{Domains: p.Domains, CIDRs: p.CIDRs}, nil)
	if len(c.Domains)+len(c.CIDRs) == 0 {
		return nil, nil, 0, fmt.Errorf("%w: nothing usable after removing special names and networks", routing.ErrInvalid)
	}
	return c.Domains, c.CIDRs, p.Skipped + st.SpecialNames + st.SpecialNets, nil
}

// CheckURL checks a list's URL by the devices' download rules.
func CheckURL(u string) error { return routing.CheckListURL(u) }

// DisplayEntry writes an entry as a person reads it: "domain:" dropped,
// punycode labels in Unicode ("xn--p1ai" as "рф"); ParseEntry reads it
// back to the same entry.
func DisplayEntry(e string) string {
	kind, v := profile.SplitDomainEntry(e)
	switch kind {
	case profile.KindDomain, profile.KindFull:
		if strings.Contains(v, "xn--") {
			if u, err := idna.ToUnicode(v); err == nil {
				v = u
			}
		}
		if kind == profile.KindFull {
			return "full:" + v
		}
		if _, err := profile.ParseCIDR(v); err == nil {
			return "domain:" + v // a name that reads as an address
		}
		return v
	}
	return e
}

// DisplayEntries writes a list's entries: the names, then the networks.
func DisplayEntries(domains, cidrs []string) []string {
	out := make([]string, 0, len(domains)+len(cidrs))
	for _, d := range domains {
		out = append(out, DisplayEntry(d))
	}
	return append(out, cidrs...)
}

// Preset is a preset of this version's catalogue.
type Preset struct {
	ID     string
	Action string
}

// Presets is this version's catalogue.
func Presets() []Preset {
	var out []Preset
	for _, p := range presets.All() {
		out = append(out, Preset{ID: p.ID, Action: p.Action})
	}
	return out
}

// ListReq is a list as an admin gives it: an ID (made up if empty), a
// name, an action and exactly one source — a preset, a URL (and its
// format), entries as typed, or an imported file's text (and its format).
type ListReq struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name,omitempty"`
	Action  string   `json:"action,omitempty"`
	Preset  string   `json:"preset,omitempty"`
	URL     string   `json:"url,omitempty"`
	Format  string   `json:"format,omitempty"`
	Entries []string `json:"entries,omitempty"`
	Text    string   `json:"text,omitempty"`
}

// Error is a request that cannot be read: Code is "bad_request",
// "url_refused" or "list_invalid".
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func bad(format string, a ...any) error {
	return &Error{Code: "bad_request", Err: fmt.Errorf(format, a...)}
}

// Lists makes the record's lists of reqs. A list's ID is the preset's for
// a preset, else "url-N" or "list-N" when not given; a list by URL
// without a name is named after its host. A preset's action is the
// preset's. A request with only an ID keeps that list of cur as it is, as
// does a request for a preset this version does not know that cur has (a
// newer admin's).
func Lists(reqs []ListReq, cur []model.RoutingList) ([]model.RoutingList, error) {
	if len(reqs) > model.MaxRoutingLists {
		return nil, &model.RoutingLimitError{What: "lists", N: len(reqs), Max: model.MaxRoutingLists}
	}
	out := make([]model.RoutingList, 0, len(reqs))
	used := map[string]bool{}
	for _, r := range reqs {
		if r.ID != "" {
			used[r.ID] = true
		}
	}
	next := func(prefix string) string {
		for n := 1; ; n++ {
			id := fmt.Sprintf("%s-%d", prefix, n)
			if !used[id] {
				used[id] = true
				return id
			}
		}
	}
	for i, r := range reqs {
		n := i + 1
		l := model.RoutingList{ID: r.ID, Name: strings.TrimSpace(r.Name), Action: r.Action}
		sources := 0
		for _, set := range []bool{r.Preset != "", r.URL != "", len(r.Entries) > 0, r.Text != ""} {
			if set {
				sources++
			}
		}
		if sources == 0 && r.ID != "" && r.Name == "" && r.Action == "" && r.Format == "" {
			found := false
			for _, c := range cur {
				if c.ID == r.ID {
					out, found = append(out, c), true
					break
				}
			}
			if found {
				continue
			}
		}
		if sources != 1 {
			return nil, bad("list %d: needs exactly one of preset, url, entries and text", n)
		}
		if r.Format != "" && r.URL == "" && r.Text == "" {
			return nil, bad("list %d: a format is for url or text", n)
		}
		switch {
		case r.Preset != "":
			p := presets.Get(r.Preset)
			if p == nil {
				// A preset of a newer catalogue the rules already have
				// stays as it is.
				if k := slices.IndexFunc(cur, func(c model.RoutingList) bool {
					return c.Preset == r.Preset && (r.ID == "" || c.ID == r.ID)
				}); k >= 0 {
					out = append(out, cur[k])
					continue
				}
				return nil, bad("list %d: no preset %q in this version", n, r.Preset)
			}
			if l.Action == "" {
				l.Action = p.Action
			}
			if l.Action != p.Action {
				return nil, bad("list %d: the preset's action is %s", n, p.Action)
			}
			if l.ID == "" {
				l.ID = p.ID
				used[p.ID] = true
			}
			l.Preset = p.ID
		case r.URL != "":
			l.URL = strings.TrimSpace(r.URL)
			if err := routing.CheckListURL(l.URL); err != nil {
				return nil, &Error{Code: "url_refused", Err: fmt.Errorf("list %d: %w", n, err)}
			}
			if r.Format != "" && r.Format != routing.FormatAuto {
				l.Format = r.Format
			}
			if l.Name == "" {
				if u, err := url.Parse(l.URL); err == nil {
					l.Name = u.Hostname()
				}
			}
			if l.ID == "" {
				l.ID = next("url")
			}
		case r.Text != "":
			d, c, _, err := ParseList(r.Text, r.Format)
			if err != nil {
				var le *profile.LimitError
				if errors.As(err, &le) {
					return nil, err
				}
				return nil, &Error{Code: "list_invalid", Err: fmt.Errorf("list %d: %w", n, err)}
			}
			l.Domains, l.CIDRs = d, c
			if l.ID == "" {
				l.ID = next("list")
			}
		default:
			seen := map[string]bool{}
			for j, e := range r.Entries {
				d, c, err := ParseEntry(e)
				if err != nil {
					return nil, bad("list %d, entry %d: %v", n, j+1, err)
				}
				if seen[d+c] {
					continue
				}
				seen[d+c] = true
				if d != "" {
					l.Domains = append(l.Domains, d)
				} else {
					l.CIDRs = append(l.CIDRs, c)
				}
			}
			if l.ID == "" {
				l.ID = next("list")
			}
		}
		switch l.Action {
		case model.RoutingProxy, model.RoutingDirect, model.RoutingBlock:
			// block: not offered, but a record may have it (docs/M5.md, 3.3).
		default:
			return nil, bad("list %d: action must be proxy or direct", n)
		}
		out = append(out, l)
	}
	return out, nil
}

// Request converts lists of the record back to requests (entries in the
// form DisplayEntry writes), so that a change can resend the others.
func Request(ls []model.RoutingList) []ListReq {
	out := make([]ListReq, 0, len(ls))
	for _, l := range ls {
		r := ListReq{ID: l.ID, Name: l.Name, Action: l.Action, Preset: l.Preset, URL: l.URL, Format: l.Format}
		if l.Source() == model.RoutingSourceInline {
			r.Entries = DisplayEntries(l.Domains, l.CIDRs)
		}
		out = append(out, r)
	}
	return out
}
