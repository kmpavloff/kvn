package routing

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"kvn/core/profile"
)

// SettingsVersion is the version of Settings this package writes.
const SettingsVersion = 1

// Settings are one access's own routing settings (client/<a-…>/routing.json,
// docs/M5.md 5): the mode, "my sites" and the lists enabled on the device.
// They never leave the device.
type Settings struct {
	Version int    `json:"version"`
	Mode    string `json:"mode"`
	// Rules are "my sites": entries as the person typed them (ParseEntry),
	// each with its action, in order.
	Rules []Rule `json:"rules"`
	// Lists are applied after the rules, in order.
	Lists []List `json:"lists"`
}

// Rule is one "my sites" entry.
type Rule struct {
	Entry  string `json:"entry"`
	Action string `json:"action"`
}

// List is a list enabled (or kept disabled) on the device. Exactly one
// source: File (an imported file, stored by the SHA-256 of its text under
// client/lists/), Preset (a preset of the app's catalogue,
// kvn/core/routing/presets; the list's ID is the preset's) or URL (a list
// the app downloads through the tunnel, in Format).
type List struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	File    string `json:"file,omitempty"`
	Preset  string `json:"preset,omitempty"`
	URL     string `json:"url,omitempty"`
	Format  string `json:"format,omitempty"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
}

// Source kinds of a list (List.Source).
const (
	SourceFile   = "file"
	SourcePreset = "preset"
	SourceURL    = "url"
)

// Source is where the list's content comes from.
func (l List) Source() string {
	switch {
	case l.Preset != "":
		return SourcePreset
	case l.URL != "":
		return SourceURL
	}
	return SourceFile
}

// DefaultSettings are the settings of an access that has none stored.
func DefaultSettings() *Settings {
	return &Settings{Version: SettingsVersion, Mode: ModeNetwork, Rules: []Rule{}, Lists: []List{}}
}

// Normalize fills defaults in place (an empty mode is ModeNetwork).
func (s *Settings) Normalize() {
	s.Version = SettingsVersion
	if s.Mode == "" {
		s.Mode = ModeNetwork
	}
	if s.Rules == nil {
		s.Rules = []Rule{}
	}
	if s.Lists == nil {
		s.Lists = []List{}
	}
	for i := range s.Rules {
		s.Rules[i].Entry = strings.TrimSpace(s.Rules[i].Entry)
	}
}

// Validate checks settings to be stored: the mode, actions (proxy or
// direct: block is not offered on the device), entries that parse, list
// IDs and sources (a URL as CheckListURL; whether a preset exists is the
// caller's: the catalogue is the app's), and the device's limits
// (*LimitError).
func (s *Settings) Validate() error {
	switch s.Mode {
	case ModeNetwork, ModeAll, ModeExcept, ModeOnly:
	default:
		return fmt.Errorf("unknown mode %q", s.Mode)
	}
	if len(s.Rules) > MaxRules {
		return &LimitError{What: "entries in my sites", N: len(s.Rules), Max: MaxRules, Key: profile.LimitRules}
	}
	if len(s.Lists) > MaxLists {
		return &LimitError{What: "lists", N: len(s.Lists), Max: MaxLists, Key: profile.LimitLists}
	}
	var c profile.Counts
	for i, r := range s.Rules {
		if err := deviceAction(r.Action); err != nil {
			return fmt.Errorf("entry %d: %w", i+1, err)
		}
		e, err := ParseEntry(r.Entry)
		if err != nil {
			return fmt.Errorf("entry %d: %w", i+1, err)
		}
		c.Add(nonEmpty(e.Domain), nonEmpty(e.CIDR))
	}
	if err := c.Check(); err != nil {
		return err
	}
	ids, urls := map[string]bool{}, map[string]bool{}
	for i, l := range s.Lists {
		sources := 0
		for _, v := range []string{l.File, l.Preset, l.URL} {
			if v != "" {
				sources++
			}
		}
		switch {
		case l.ID == "" || len(l.ID) > maxIDLen:
			return fmt.Errorf("list %d: bad id", i+1)
		case ids[l.ID]:
			return fmt.Errorf("list %d: duplicate id", i+1)
		case len(l.Name) > maxNameLen:
			return fmt.Errorf("list %d: name too long", i+1)
		case sources != 1:
			return fmt.Errorf("list %d: needs exactly one source (file, preset or url)", i+1)
		case l.File != "" && !validFileID(l.File):
			return fmt.Errorf("list %d: no file", i+1)
		case l.Preset != "" && l.ID != l.Preset:
			return fmt.Errorf("list %d: a preset's list has the preset's id", i+1)
		case l.Format != "" && l.URL == "":
			return fmt.Errorf("list %d: a format is only for lists by URL", i+1)
		}
		if l.URL != "" {
			if err := CheckListURL(l.URL); err != nil {
				return fmt.Errorf("list %d: %w", i+1, err)
			}
			if urls[l.URL] {
				return fmt.Errorf("list %d: the same URL twice", i+1)
			}
			urls[l.URL] = true
			switch l.Format {
			case "", FormatAuto, FormatDomains, FormatCIDRs, FormatAmnezia, FormatV2fly:
			default:
				return fmt.Errorf("list %d: unknown format %q", i+1, l.Format)
			}
		}
		ids[l.ID] = true
		if err := deviceAction(l.Action); err != nil {
			return fmt.Errorf("list %d: %w", i+1, err)
		}
	}
	return nil
}

func deviceAction(a string) error {
	if a != profile.ActionProxy && a != profile.ActionDirect {
		return fmt.Errorf("action must be proxy or direct, not %q", a)
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// validFileID: a file list's ID is the hex SHA-256 of its text.
func validFileID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidFileID reports whether id names a stored list file.
func ValidFileID(id string) bool { return validFileID(id) }

// Network is the network's layer (the network's routing record, M5.4),
// with the content of its lists resolved; nil: the network sets nothing.
type Network struct {
	Mode      string
	Lists     []NetworkList
	UpdatedAt time.Time
}

// NetworkList is one list of the network with its content (empty with
// Error set when the content is not available: Code is a List* code,
// Limit the limit a download exceeded).
type NetworkList struct {
	ID, Name, Action string
	// Source: "preset", "url" or "inline"; Preset the preset's ID.
	Source         string
	Preset         string
	Domains, CIDRs []string
	Error          string
	Code           string
	Limit          *LimitError
}

// Why a network list does not apply, besides the List* codes of the
// device's lists.
const (
	// ListURLRefused: the list's URL is not one this device downloads
	// from (CheckListURL).
	ListURLRefused = "url_refused"
	// ListUnsupported: the list asks for something this version cannot
	// do (an action it does not know).
	ListUnsupported = "unsupported"
)

// Content is a list's entries (a stored file, a preset, a download).
type Content struct {
	Domains []string
	CIDRs   []string
}

// ContentFunc returns the content of a list of the device's settings; an
// error that is a *ListError or a *LimitError says why it is not
// available.
type ContentFunc func(l List) (*Content, error)

// ErrFileMissing: a list's file is gone or cannot be read.
var ErrFileMissing = &ListError{Code: ListFileMissing, Err: errors.New("routing: list file missing")}

// Why a list does not apply (ListState.Code, ListError.Code).
const (
	// ListLimitExceeded: the list (alone, or with the lists before it)
	// exceeds a limit of the format; ListState.Limit says which.
	ListLimitExceeded = "limit_exceeded"
	// ListFileMissing: an imported list's file cannot be read.
	ListFileMissing = "file_missing"
	// ListNotLoaded: a list by URL (or a preset without a snapshot) has
	// not been downloaded yet, or every download failed.
	ListNotLoaded = "not_loaded"
	// ListUnknownPreset: the preset is not in this app's catalogue.
	ListUnknownPreset = "unknown_preset"
)

// ListError is why a list's content is not available.
type ListError struct {
	Code string
	Err  error
}

func (e *ListError) Error() string { return e.Err.Error() }
func (e *ListError) Unwrap() error { return e.Err }

// Origin says where a compiled rule comes from.
type Origin struct {
	Via  string `json:"via"`
	List string `json:"list,omitempty"`
	Name string `json:"name,omitempty"`
	// Preset is the preset's ID for a list from the catalogue.
	Preset string `json:"preset,omitempty"`
}

// ListState is what became of a list in the compilation.
type ListState struct {
	ID      string `json:"id"`
	Domains int    `json:"domains"`
	CIDRs   int    `json:"cidrs"`
	// Active: the list's rules are in the compiled set (enabled, the mode
	// applies lists, content available, within the limits).
	Active bool `json:"active"`
	// Error explains why an enabled list is not applied (English); Code
	// is the same as a List* constant, and Limit the limit it exceeds.
	Error string      `json:"error,omitempty"`
	Code  string      `json:"code,omitempty"`
	Limit *LimitError `json:"-"`
}

// Compiled is the result for the engine (Routing) with what a check, the
// screen and diagnostics need.
type Compiled struct {
	Mode          string // the device's setting
	ModeEffective string // ModeAll, ModeExcept or ModeOnly
	Routing       profile.Routing
	Origins       []Origin // one per Routing.Rules
	Lists         []ListState
	NetworkLists  []ListState
	Totals        profile.Counts

	once sync.Once
	m    []ruleMatcher
}

// EffectiveMode is the mode that applies: the device's, or for
// ModeNetwork the network's (ModeAll without one).
func EffectiveMode(device string, net *Network) string {
	switch device {
	case ModeAll, ModeExcept, ModeOnly:
		return device
	}
	if net != nil {
		switch net.Mode {
		case ModeExcept, ModeOnly:
			return net.Mode
		}
	}
	return ModeAll
}

// Compile builds the engine's routing from the device's settings and the
// network's layer (nil: none), in the order of docs/M5.md 3.1: "my sites"
// (consecutive entries with the same action form one rule), the device's
// enabled lists in their order, the network's lists, then the default of
// the mode. In ModeAll there are no rules (M2). A list whose content is
// missing or would exceed a limit of the format is left out as a whole,
// with the reason in its ListState; content gives the content of a list.
func Compile(s *Settings, net *Network, content ContentFunc) *Compiled {
	if s == nil {
		s = DefaultSettings()
	}
	c := &Compiled{Mode: s.Mode, ModeEffective: EffectiveMode(s.Mode, net)}
	if c.Mode == "" {
		c.Mode = ModeNetwork
	}
	apply := c.ModeEffective != ModeAll
	if c.ModeEffective == ModeOnly {
		c.Routing.Default = profile.ActionDirect
	}
	var totals profile.Counts
	add := func(rule profile.Rule, o Origin) *LimitError {
		next := totals
		next.Add(rule.Domains, rule.CIDRs)
		if err := next.Check(); err != nil {
			return err.(*LimitError)
		}
		totals = next
		if len(rule.Domains)+len(rule.CIDRs) > 0 {
			c.Routing.Rules = append(c.Routing.Rules, rule)
			c.Origins = append(c.Origins, o)
		}
		return nil
	}

	if apply {
		var cur *profile.Rule
		flush := func() {
			if cur != nil {
				add(*cur, Origin{Via: ViaDeviceRule}) // within the limits: Validate
				cur = nil
			}
		}
		for _, r := range s.Rules {
			e, err := ParseEntry(r.Entry)
			if err != nil || deviceAction(r.Action) != nil {
				continue // Validate refuses these; a damaged file is not fatal
			}
			if cur != nil && cur.Action != r.Action {
				flush()
			}
			if cur == nil {
				cur = &profile.Rule{Action: r.Action}
			}
			if e.Domain != "" {
				cur.Domains = append(cur.Domains, e.Domain)
			} else {
				cur.CIDRs = append(cur.CIDRs, e.CIDR)
			}
		}
		flush()
	}

	for _, l := range s.Lists {
		st := ListState{ID: l.ID}
		var cont *Content
		err := errors.New("no content")
		if content != nil {
			cont, err = content(l)
		}
		if err != nil {
			if l.Enabled {
				st.Error, st.Code = err.Error(), ListNotLoaded
				var le *ListError
				var lim *LimitError
				switch {
				case errors.As(err, &lim):
					st.Code, st.Limit = ListLimitExceeded, lim
				case errors.As(err, &le):
					st.Code = le.Code
				}
			}
			c.Lists = append(c.Lists, st)
			continue
		}
		cidrs := cont.CIDRs
		if l.Action == profile.ActionDirect {
			cidrs, _ = WithoutResolvers(cidrs)
		}
		st.Domains, st.CIDRs = len(cont.Domains), len(cidrs)
		if l.Enabled && apply && deviceAction(l.Action) == nil {
			o := Origin{Via: ViaDeviceList, List: l.ID, Name: l.Name, Preset: l.Preset}
			if lim := add(profile.Rule{Action: l.Action, Domains: cont.Domains, CIDRs: cidrs}, o); lim == nil {
				st.Active = true
			} else {
				st.Error, st.Code, st.Limit = "the lists together exceed the limits: "+lim.Error(), ListLimitExceeded, lim
			}
		}
		c.Lists = append(c.Lists, st)
	}

	if net != nil {
		for _, l := range net.Lists {
			cidrs := l.CIDRs
			if l.Action == profile.ActionDirect {
				cidrs, _ = WithoutResolvers(cidrs)
			}
			st := ListState{ID: l.ID, Domains: len(l.Domains), CIDRs: len(cidrs), Error: l.Error, Code: l.Code, Limit: l.Limit}
			if l.Error != "" && st.Code == "" {
				st.Code = ListNotLoaded
			}
			if apply && l.Error == "" {
				switch l.Action {
				case profile.ActionProxy, profile.ActionDirect, profile.ActionBlock:
					o := Origin{Via: ViaNetworkList, List: l.ID, Name: l.Name, Preset: l.Preset}
					if lim := add(profile.Rule{Action: l.Action, Domains: l.Domains, CIDRs: cidrs}, o); lim == nil {
						st.Active = true
					} else {
						st.Error, st.Code, st.Limit = "the lists together exceed the limits: "+lim.Error(), ListLimitExceeded, lim
					}
				default:
					st.Error, st.Code = "unknown action", ListUnsupported
				}
			}
			c.NetworkLists = append(c.NetworkLists, st)
		}
	}
	c.Totals = totals
	return c
}

// Direct reports whether some traffic can go direct other than the local
// network (the platforms say "part of the traffic goes direct").
func (c *Compiled) Direct() bool {
	if c.Routing.DefaultAction() == profile.ActionDirect {
		return true
	}
	for _, r := range c.Routing.Rules {
		if r.Action == profile.ActionDirect {
			return true
		}
	}
	return false
}
