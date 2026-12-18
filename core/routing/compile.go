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
// client/lists/), Preset or URL (later steps of M5; not compiled yet).
type List struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	File    string `json:"file,omitempty"`
	Preset  string `json:"preset,omitempty"`
	URL     string `json:"url,omitempty"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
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
// IDs and sources, and the device's limits (*LimitError). Lists from
// presets and links are not supported yet.
func (s *Settings) Validate() error {
	switch s.Mode {
	case ModeNetwork, ModeAll, ModeExcept, ModeOnly:
	default:
		return fmt.Errorf("unknown mode %q", s.Mode)
	}
	if len(s.Rules) > MaxRules {
		return &LimitError{What: "entries in my sites", N: len(s.Rules), Max: MaxRules}
	}
	if len(s.Lists) > MaxLists {
		return &LimitError{What: "lists", N: len(s.Lists), Max: MaxLists}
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
	ids := map[string]bool{}
	for i, l := range s.Lists {
		switch {
		case l.ID == "" || len(l.ID) > maxIDLen:
			return fmt.Errorf("list %d: bad id", i+1)
		case ids[l.ID]:
			return fmt.Errorf("list %d: duplicate id", i+1)
		case len(l.Name) > maxNameLen:
			return fmt.Errorf("list %d: name too long", i+1)
		case l.Preset != "" || l.URL != "":
			return fmt.Errorf("list %d: lists from presets and links are not supported yet", i+1)
		case !validFileID(l.File):
			return fmt.Errorf("list %d: no file", i+1)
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
// Error set when the content is not available).
type NetworkList struct {
	ID, Name, Action string
	Source           string
	Domains, CIDRs   []string
	Error            string
}

// Content is a list's entries (a stored file, a preset, a download).
type Content struct {
	Domains []string
	CIDRs   []string
}

// FileFunc returns the content of a stored list file.
type FileFunc func(id string) (*Content, error)

// ErrFileMissing: a list's file is gone or cannot be read.
var ErrFileMissing = errors.New("routing: list file missing")

// Origin says where a compiled rule comes from.
type Origin struct {
	Via  string `json:"via"`
	List string `json:"list,omitempty"`
	Name string `json:"name,omitempty"`
}

// ListState is what became of a list in the compilation.
type ListState struct {
	ID      string `json:"id"`
	Domains int    `json:"domains"`
	CIDRs   int    `json:"cidrs"`
	// Active: the list's rules are in the compiled set (enabled, the mode
	// applies lists, content available, within the limits).
	Active bool `json:"active"`
	// Error explains why an enabled list is not applied.
	Error string `json:"error,omitempty"`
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
// enabled lists, the network's lists, then the default of the mode. In
// ModeAll there are no rules (M2). A list whose content is missing or
// would exceed a limit of the format is left out as a whole, with the
// reason in its ListState; files gives the content of file lists.
func Compile(s *Settings, net *Network, files FileFunc) *Compiled {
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
	add := func(rule profile.Rule, o Origin) bool {
		next := totals
		next.Add(rule.Domains, rule.CIDRs)
		if next.Check() != nil {
			return false
		}
		totals = next
		if len(rule.Domains)+len(rule.CIDRs) > 0 {
			c.Routing.Rules = append(c.Routing.Rules, rule)
			c.Origins = append(c.Origins, o)
		}
		return true
	}

	if apply {
		var cur *profile.Rule
		flush := func() {
			if cur != nil {
				add(*cur, Origin{Via: ViaDeviceRule})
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
		var content *Content
		var err error
		switch {
		case l.File != "" && files != nil:
			content, err = files(l.File)
		default:
			err = errors.New("not available in this version")
		}
		if err != nil {
			if l.Enabled {
				st.Error = err.Error()
			}
			c.Lists = append(c.Lists, st)
			continue
		}
		st.Domains, st.CIDRs = len(content.Domains), len(content.CIDRs)
		if l.Enabled && apply && deviceAction(l.Action) == nil {
			if add(profile.Rule{Action: l.Action, Domains: content.Domains, CIDRs: content.CIDRs}, Origin{Via: ViaDeviceList, List: l.ID, Name: l.Name}) {
				st.Active = true
			} else {
				st.Error = "limit_exceeded: the lists together exceed the limits"
			}
		}
		c.Lists = append(c.Lists, st)
	}

	if net != nil {
		for _, l := range net.Lists {
			st := ListState{ID: l.ID, Domains: len(l.Domains), CIDRs: len(l.CIDRs), Error: l.Error}
			if apply && l.Error == "" {
				switch l.Action {
				case profile.ActionProxy, profile.ActionDirect, profile.ActionBlock:
					if add(profile.Rule{Action: l.Action, Domains: l.Domains, CIDRs: l.CIDRs}, Origin{Via: ViaNetworkList, List: l.ID, Name: l.Name}) {
						st.Active = true
					} else {
						st.Error = "limit_exceeded: the lists together exceed the limits"
					}
				default:
					st.Error = "unknown action"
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
