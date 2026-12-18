package kvncore

import (
	"context"
	"time"

	"kvn/core/internal/callapi"
	"kvn/core/internal/netrouting"
	"kvn/internal/adminops"
	"kvn/internal/model"
)

// The network's split tunnelling rules on the admin side (docs/M5.md,
// 4 and 12.1): cluster.routing_get and cluster.routing_set work on the
// routing record of the active managed network, signed with this app's
// admin key and delivered like cluster.rename. Entries, files and URLs
// are read with the device's syntax (internal/netrouting); the servers'
// support for handing the rules to devices comes with the result.

// clusterRoutingList is a list of the network's rules for the admin.
type clusterRoutingList struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Action string `json:"action"`
	// Source: "preset", "url" or "inline".
	Source string `json:"source"`
	Preset string `json:"preset,omitempty"`
	URL    string `json:"url,omitempty"`
	Format string `json:"format,omitempty"`
	// Entries: an inline list's entries as a person writes them
	// (routing_set reads them back).
	Entries []string `json:"entries,omitempty"`
	Domains int      `json:"domains"`
	CIDRs   int      `json:"cidrs"`
}

type clusterRoutingRules struct {
	Mode      string               `json:"mode"`
	Lists     []clusterRoutingList `json:"lists"`
	UpdatedAt time.Time            `json:"updated_at"`
	Author    string               `json:"author,omitempty"`
}

type clusterRoutingLimits struct {
	Lists   int `json:"lists"`
	Entries int `json:"entries"`
	Bytes   int `json:"bytes"`
}

// clusterRoutingInfo is the result of cluster.routing_get and
// cluster.routing_set.
type clusterRoutingInfo struct {
	// Routing is null when the network has no rules.
	Routing *clusterRoutingRules `json:"routing"`
	// Unreadable: the network has rules this version cannot read (a newer
	// admin's); routing_set replaces them.
	Unreadable bool                     `json:"unreadable"`
	Servers    []adminops.RoutingServer `json:"servers"`
	Presets    []presetInfo             `json:"presets"`
	Limits     clusterRoutingLimits     `json:"limits"`
	// Delivery: routing_set only.
	Delivery *adminops.Delivery `json:"delivery,omitempty"`
}

type clusterRoutingSetReq struct {
	// Mode: absent keeps it; "" takes it away.
	Mode *string `json:"mode,omitempty"`
	// Lists: absent keeps them; the array replaces them all.
	Lists *[]netrouting.ListReq `json:"lists,omitempty"`
	// Clear deletes the rules (mode and lists must be absent).
	Clear bool `json:"clear,omitempty"`
}

func newClusterRoutingInfo(st *adminops.RoutingState) *clusterRoutingInfo {
	out := &clusterRoutingInfo{Unreadable: st.Unreadable, Servers: st.Servers, Presets: catalogue(), Delivery: st.Delivery,
		Limits: clusterRoutingLimits{Lists: model.MaxRoutingLists, Entries: model.MaxRoutingEntries, Bytes: model.MaxRoutingBytes}}
	if out.Servers == nil {
		out.Servers = []adminops.RoutingServer{}
	}
	if r := st.Routing; r != nil {
		rr := &clusterRoutingRules{Mode: r.Mode, Lists: []clusterRoutingList{}, UpdatedAt: st.UpdatedAt, Author: st.Author}
		for _, l := range r.Lists {
			cl := clusterRoutingList{ID: l.ID, Name: l.Name, Action: l.Action, Source: l.Source(), Preset: l.Preset, URL: l.URL,
				Format: l.Format, Domains: len(l.Domains), CIDRs: len(l.CIDRs)}
			if cl.Source == model.RoutingSourceInline {
				cl.Entries = netrouting.DisplayEntries(l.Domains, l.CIDRs)
			}
			rr.Lists = append(rr.Lists, cl)
		}
		out.Routing = rr
	}
	return out
}

func (c *Core) registerClusterRouting() {
	d := c.d
	d.Register("cluster.routing_get", adminMethod(c, func(ctx context.Context, a *adminops.Admin, _ *empty) (any, error) {
		st, err := a.RoutingGet(ctx)
		if err != nil {
			return nil, err
		}
		return newClusterRoutingInfo(st), nil
	}))
	d.Register("cluster.routing_set", adminMethod(c, func(ctx context.Context, a *adminops.Admin, r *clusterRoutingSetReq) (any, error) {
		if r.Clear && (r.Mode != nil || r.Lists != nil) {
			return nil, callapi.Errorf(callapi.CodeBadRequest, "clear goes without mode and lists")
		}
		if r.Mode != nil {
			switch *r.Mode {
			case "", model.RoutingModeAll, model.RoutingModeExcept, model.RoutingModeOnly:
			default:
				return nil, callapi.Errorf(callapi.CodeBadRequest, "mode must be all, except, only or empty")
			}
		}
		st, err := a.RoutingSet(ctx, func(cur *model.Routing) (*model.Routing, error) {
			if r.Clear {
				return nil, nil
			}
			next := &model.Routing{Lists: []model.RoutingList{}}
			if cur != nil {
				next.Mode, next.Lists = cur.Mode, cur.Lists
			}
			if r.Mode != nil {
				next.Mode = *r.Mode
			}
			if r.Lists != nil {
				ls, err := netrouting.Lists(*r.Lists, next.Lists)
				if err != nil {
					return nil, err
				}
				next.Lists = ls
			}
			return next, nil
		})
		if err != nil {
			// Also not_delivered (saved locally, sent with the next
			// command) and rejected; the log has the delivery.
			return nil, err
		}
		return newClusterRoutingInfo(st), nil
	}))
}
