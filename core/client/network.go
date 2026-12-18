package client

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"kvn/core/routing"
	"kvn/core/routing/presets"
	"kvn/internal/model"
	"kvn/internal/state"
)

// The network's rules (docs/M5.md, 4): the routing record comes with the
// profile, verified under the root key and kept with the other records in
// the access's sealed state file; records merge last-writer-wins, so a
// node that does not hand the record out (an agent before M5.4) takes
// nothing away, and a tombstone does. The device compiles the network's
// lists after its own (routing.Compile): presets from the app's snapshot
// or cache, lists by URL downloaded through the tunnel like the user's
// (the same cache, schedule and limits), entries of the record with
// special-use names and networks removed as from a download.

// NetworkListPrefix marks a network list's ID among the device's lists
// in a download (UpdateOptions.IDs, ListResult.ID): "network:<id>".
const NetworkListPrefix = "network:"

// NetworkRules is the network's routing record as this access has it.
type NetworkRules struct {
	// Rules: nil when the network has none (no record, or a tombstone) or
	// the record cannot be read by this version (Unreadable).
	Rules      *model.Routing
	Unreadable bool
	// UpdatedAt: when the admin signed the version in force (zero: none);
	// Stamp identifies that version (empty: no record).
	UpdatedAt time.Time
	Stamp     string
}

// NetworkRules returns the network's rules from the stored records.
func (c *Client) NetworkRules() (*NetworkRules, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.networkRulesLocked()
}

func (c *Client) networkRulesLocked() (*NetworkRules, error) {
	s, err := c.load()
	if err != nil {
		return nil, err
	}
	rep, err := s.replica()
	if err != nil {
		return nil, err
	}
	view, _ := model.NewView(rep)
	return networkRulesOf(rep, view), nil
}

func networkRulesOf(rep *state.Replica, view *model.View) *NetworkRules {
	out := &NetworkRules{Rules: view.Routing}
	rec, ok := rep.Get(model.KindRouting, rep.ClusterID())
	if !ok {
		return out
	}
	out.Stamp = fmt.Sprintf("%d.%d.%s", rec.Version.Wall, rec.Version.Counter, rec.Author)
	if rec.Deleted {
		out.Stamp += "-"
		return out
	}
	out.UpdatedAt = time.UnixMilli(rec.Version.Wall).UTC()
	out.Unreadable = view.Routing == nil
	return out
}

// networkLists are the network's lists as device lists (enabled, by
// their source), in the order they apply: lists by URL and entries in the
// record's order, then presets in the catalogue's order — the same rule
// as for the device's own lists (docs/M5.md, 17.6): a blocked site in .ru
// goes through the VPN although ru-direct sends .ru direct, whatever
// order the admin added the presets in.
func networkLists(r *model.Routing) []model.RoutingList {
	if r == nil {
		return nil
	}
	out := slices.Clone(r.Lists)
	slices.SortStableFunc(out, func(a, b model.RoutingList) int {
		ra, rb := -1, -1
		if a.Preset != "" {
			ra = presets.Rank(a.Preset)
		}
		if b.Preset != "" {
			rb = presets.Rank(b.Preset)
		}
		return ra - rb
	})
	return out
}

// asDeviceList is a network list with a preset or a URL as a device list
// (the cache and the downloads are shared); its ID is NetworkListPrefix +
// the network list's.
func asDeviceList(l model.RoutingList) routing.List {
	return routing.List{ID: NetworkListPrefix + l.ID, Name: l.Name, Preset: l.Preset, URL: l.URL, Format: l.Format,
		Action: l.Action, Enabled: true}
}

// downloadable reports whether a network list is one the device
// downloads: a preset of this version's catalogue, or a URL the device
// may download from.
func downloadable(l model.RoutingList) bool {
	switch {
	case l.Preset != "":
		return presets.Get(l.Preset) != nil
	case l.URL != "":
		return routing.CheckListURL(l.URL) == nil
	}
	return false
}

// network is the network's layer for the compilation: each list with its
// content or why it has none (nil without rules).
func (c *Client) network(nr *NetworkRules) *routing.Network {
	if nr == nil || nr.Rules == nil {
		return nil
	}
	net := &routing.Network{Mode: nr.Rules.Mode, UpdatedAt: nr.UpdatedAt, Lists: []routing.NetworkList{}}
	for _, l := range networkLists(nr.Rules) {
		nl := routing.NetworkList{ID: l.ID, Name: l.Name, Action: l.Action, Source: l.Source(), Preset: l.Preset}
		var cont *routing.Content
		var err error
		switch nl.Source {
		case model.RoutingSourceInline:
			// The admin's entries are data from another person: they lose
			// what no list may decide, as a download does.
			cont, _ = routing.CleanDownloaded(&routing.Content{Domains: l.Domains, CIDRs: l.CIDRs}, nil)
		case model.RoutingSourceURL:
			if uerr := routing.CheckListURL(l.URL); uerr != nil {
				err = &routing.ListError{Code: routing.ListURLRefused, Err: uerr}
				break
			}
			cont, err = c.Content(asDeviceList(l))
		default:
			cont, err = c.Content(asDeviceList(l))
		}
		if err != nil {
			nl.Error, nl.Code = err.Error(), routing.ListNotLoaded
			var le *routing.ListError
			var lim *routing.LimitError
			switch {
			case errors.As(err, &lim):
				nl.Code, nl.Limit = routing.ListLimitExceeded, lim
			case errors.As(err, &le):
				nl.Code = le.Code
			}
		} else {
			nl.Domains, nl.CIDRs = cont.Domains, cont.CIDRs
		}
		net.Lists = append(net.Lists, nl)
	}
	return net
}

// Network returns the network's rules as stored and its layer with the
// lists' content.
func (c *Client) Network() (*NetworkRules, *routing.Network, error) {
	nr, err := c.NetworkRules()
	if err != nil {
		return nil, nil, err
	}
	return nr, c.network(nr), nil
}

// NetworkDownloads are the network's lists the device downloads (presets
// it knows and lists by URL it may download from), as device lists.
func (c *Client) NetworkDownloads() ([]routing.List, error) {
	nr, err := c.NetworkRules()
	if err != nil {
		return nil, err
	}
	var out []routing.List
	if nr.Rules != nil {
		for _, l := range networkLists(nr.Rules) {
			if downloadable(l) {
				out = append(out, asDeviceList(l))
			}
		}
	}
	return out, nil
}

// NetworkListInfo is the state of a network list with a preset or a URL
// (zero for entries in the record).
func (a *Accesses) NetworkListInfo(c *Client, l model.RoutingList) ListInfo {
	if l.Preset == "" && l.URL == "" {
		return ListInfo{}
	}
	return a.ListInfo(c, asDeviceList(l))
}

// NetworkListsOrdered exposes the order network lists apply in.
func NetworkListsOrdered(r *model.Routing) []model.RoutingList { return networkLists(r) }
