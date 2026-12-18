package adminops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// The network's split tunnelling rules (docs/M5.md, 4): one routing
// record per cluster, signed by this home's admin key like any cluster
// setting and delivered to the servers. Agents since M5.4 hand it to every
// device with its profile (feature "routing"); older agents keep and
// forward it but do not hand it out, so the result names the servers
// that do not. How entries, files and presets are read from what an admin
// types is the caller's (RoutingSyntax): the record holds entries in the
// engine's notation.

// RoutingServer says whether a server hands the network's rules to
// devices: Routing is nil when that is not known (the server was not
// reached and no reachable server holds its report).
type RoutingServer struct {
	Name    string `json:"name"`
	NodeID  string `json:"node_id"`
	Routing *bool  `json:"routing"`
}

// RoutingState is the network's rules as this home knows them after a
// sync, and the servers.
type RoutingState struct {
	// Routing is nil when the network has no rules (or only a record this
	// version cannot read: Unreadable).
	Routing *model.Routing
	// Unreadable: there is a live record this version cannot read (a
	// newer admin's); setting the rules replaces it.
	Unreadable bool
	UpdatedAt  time.Time
	Author     string
	Servers    []RoutingServer
	// Delivery is set by RoutingSet.
	Delivery *Delivery
}

// RoutingGet syncs with the servers and returns the network's rules.
func (a *Admin) RoutingGet(ctx context.Context) (*RoutingState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return nil, errorf(CodeBusy, "an operation on the admin data is running")
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.routingState(ctx), nil
}

// RoutingSet syncs with the servers, gives the current rules (nil if
// none) to change, and signs and delivers the result: a new version of
// the routing record, or its deletion when change returns nil or rules
// without a mode and lists. Nothing is signed if the rules stay the same.
// change may return an *Error (bad_request, limit_exceeded, url_refused);
// the result is validated (model.Routing.Validate) before it is signed.
func (a *Admin) RoutingSet(ctx context.Context, change func(cur *model.Routing) (*model.Routing, error)) (*RoutingState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return nil, errorf(CodeBusy, "an operation on the admin data is running")
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id := c.rep.ClusterID()
	var cur *model.Routing
	if v := c.view(); v.Routing != nil {
		cp := *v.Routing
		cp.Lists = slices.Clone(v.Routing.Lists)
		cur = &cp
	}
	next, err := change(cur)
	if err != nil {
		return nil, err
	}
	if next != nil && next.Mode == "" && len(next.Lists) == 0 {
		next = nil
	}
	var rec state.Record
	switch {
	case next == nil:
		old, ok := c.rep.Get(model.KindRouting, id)
		if !ok || old.Deleted {
			c.logf("the network has no rules; nothing to change")
			return c.routingState(ctx), nil
		}
		if rec, err = c.sign(model.KindRouting, id, nil, true); err != nil {
			return nil, err
		}
	default:
		if next.Lists == nil {
			next.Lists = []model.RoutingList{}
		}
		if err := CheckRouting(next); err != nil {
			return nil, err
		}
		if cur != nil && routingEqual(cur, next) {
			c.logf("the network's rules are already so; nothing to change")
			return c.routingState(ctx), nil
		}
		if rec, err = c.sign(model.KindRouting, id, next, false); err != nil {
			return nil, err
		}
	}
	d, err := c.commitCounted(ctx, rec)
	st := c.routingState(ctx)
	st.Delivery = &d
	if err != nil {
		return st, err
	}
	return st, nil
}

// CheckRouting validates rules about to be signed: the record's size and
// content (model.Decode's checks), with the limits as limit_exceeded and
// URLs that are not allowed as url_refused.
func CheckRouting(r *model.Routing) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > model.MaxRoutingBytes {
		return &Error{Code: CodeLimitExceeded, Err: &model.RoutingLimitError{What: "bytes", N: len(b), Max: model.MaxRoutingBytes}}
	}
	if err := r.Validate(); err != nil {
		var le *model.RoutingLimitError
		switch {
		case errors.As(err, &le):
			return &Error{Code: CodeLimitExceeded, Err: err}
		case errors.Is(err, model.ErrRoutingURL):
			return &Error{Code: CodeURLRefused, Err: err}
		}
		return &Error{Code: CodeBadRequest, Err: err}
	}
	return nil
}

func routingEqual(a, b *model.Routing) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// routingState reads the rules from the synced copy and asks the
// connected servers (and the reports they hold of the others) whether
// they hand the rules to devices.
func (c *cluster) routingState(ctx context.Context) *RoutingState {
	v, _ := model.NewView(c.rep)
	st := &RoutingState{Routing: v.Routing, Servers: []RoutingServer{}}
	if rec, ok := c.rep.Get(model.KindRouting, c.rep.ClusterID()); ok && !rec.Deleted {
		st.UpdatedAt = time.UnixMilli(rec.Version.Wall).UTC()
		st.Author = string(rec.Author)
		st.Unreadable = v.Routing == nil
	}
	known := map[string]bool{}
	for _, s := range c.sessions {
		info, err := s.API.Info(ctx)
		if err != nil || s.Server.NodeID == "" {
			continue
		}
		known[s.Server.NodeID] = info.Has(agentapi.FeatureRouting)
	}
	var unreached []string
	for id := range v.Nodes {
		if _, ok := known[id]; !ok {
			unreached = append(unreached, id)
		}
	}
	if len(unreached) > 0 {
		for id, r := range latestReports(ctx, v, c.sessions) {
			if _, ok := known[id]; ok {
				continue
			}
			var p agentapi.ReportPayload
			if json.Unmarshal(r.r.Payload, &p) == nil {
				known[id] = slices.Contains(p.Features, agentapi.FeatureRouting)
			}
		}
	}
	for _, id := range sortedKeys(v.Nodes) {
		s := RoutingServer{Name: v.Nodes[id].Name, NodeID: id}
		if has, ok := known[id]; ok {
			s.Routing = &has
		}
		st.Servers = append(st.Servers, s)
	}
	slices.SortStableFunc(st.Servers, func(a, b RoutingServer) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return st
}
