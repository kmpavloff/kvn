package kvncore

import (
	"context"
	"time"

	"kvn/core/client"
	"kvn/core/engine"
	"kvn/core/internal/callapi"
	"kvn/core/internal/vpnhost"
	"kvn/core/routing"
	"kvn/core/routing/presets"
	"kvn/internal/model"
)

// Presets and lists by URL (docs/M5.md, 6.2 and 7): the catalogue
// (routing.presets), the update operation (routing.update), the schedule
// and the events routing.updating and routing.updated. Downloads go only
// through the tunnel (client/lists.go): the running engine's, else
// temporary tunnels to the active access's nodes. The schedule runs while
// the VPN of this core runs the active access or the UI is visible
// (vpn.monitor); its timers do not wake the device.

// listTick is how often the schedule looks for lists that are due.
const listTick = 10 * time.Minute

// presetInfo is a preset of the catalogue (routing.presets).
type presetInfo struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	// Heavy: large (tens of MB of the engine's memory), downloaded when
	// enabled; the screen says so.
	Heavy bool `json:"heavy"`
	// SnapshotAt: the date of the snapshot built into the app (none for a
	// preset without one); Domains and CIDRs its size.
	SnapshotAt *time.Time `json:"snapshot_at,omitempty"`
	Domains    int        `json:"domains"`
	CIDRs      int        `json:"cidrs"`
	// EveryHours is how often the app updates it.
	EveryHours int `json:"every_hours"`
	// Hosts are where it comes from.
	Hosts []string `json:"hosts"`
}

func catalogue() []presetInfo {
	out := []presetInfo{}
	for _, p := range presets.All() {
		pi := presetInfo{ID: p.ID, Action: p.Action, Heavy: p.Heavy, EveryHours: int(p.Every / time.Hour), Hosts: p.Hosts()}
		if s := p.Snapshot(); s != nil {
			at := s.Date.UTC()
			pi.SnapshotAt, pi.Domains, pi.CIDRs = &at, len(s.Content.Domains), len(s.Content.CIDRs)
		}
		out = append(out, pi)
	}
	return out
}

type routingUpdateReq struct {
	callapi.OpField
	ID    string `json:"id,omitempty"`
	Force bool   `json:"force,omitempty"`
}

// listResult is one list in routing.update's result and routing.updated.
type listResult struct {
	ID      string              `json:"id"`
	Updated bool                `json:"updated"`
	Error   *client.ListFailure `json:"error,omitempty"`
}

func (c *Core) registerLists() {
	d := c.d
	d.Register("routing.presets", method(c, func(ctx context.Context, _ *struct{}) (any, error) {
		return map[string]any{"presets": catalogue(), "notice": presets.Notice}, nil
	}))
	d.Register("routing.update", longMethod(c, func(r *routingUpdateReq) string { return r.OperationID },
		func(r *routingUpdateReq) (string, error) {
			if _, _, _, err := c.access(r.ID); err != nil {
				return "", err
			}
			return "routing.update", nil
		},
		func(ctx context.Context, r *routingUpdateReq) (any, error) {
			cl, id, _, err := c.access(r.ID)
			if err != nil {
				return nil, err
			}
			rep := reporterOf(ctx)
			opts := client.UpdateOptions{All: r.Force, Engine: c.runningEngine(id), Progress: func(list string, done, total int64) {
				if rep != nil {
					rep.Progress("download", map[string]any{"asset": list, "done": done, "total": total})
				}
			}}
			res, err := c.updateLists(ctx, cl, id, opts)
			if err != nil {
				return nil, err
			}
			return map[string]any{"id": id, "lists": res}, nil
		}))
	c.listNudge = make(chan struct{}, 1)
	c.vpn.OnForeground(func(fg bool) {
		if fg {
			c.nudgeLists()
		}
	})
	go c.listLoop(d.Context())
}

// reporterOf is the call's reporter, for progress (nil outside a call).
func reporterOf(ctx context.Context) *callapi.Reporter {
	r, _ := ctx.Value(reporterKey{}).(*callapi.Reporter)
	return r
}

type reporterKey struct{}

// nudgeLists makes the schedule look now.
func (c *Core) nudgeLists() {
	select {
	case c.listNudge <- struct{}{}:
	default:
	}
}

func (c *Core) listLoop(ctx context.Context) {
	t := time.NewTicker(listTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.listNudge:
		}
		c.scheduledUpdate(ctx)
	}
}

// scheduledUpdate updates the active access's lists that are due, while
// the VPN of this core runs it or the UI is visible, and not in the mode
// "everything through the VPN" (the lists do not apply then).
func (c *Core) scheduledUpdate(ctx context.Context) {
	cl, id, err := c.accesses.Active()
	if err != nil {
		return
	}
	e := c.runningEngine(id)
	if e == nil && !c.vpn.Foreground() {
		return
	}
	s, err := cl.Routing()
	if err != nil || routing.EffectiveMode(s.Mode, networkOf(cl)) == routing.ModeAll {
		return
	}
	c.updateLists(ctx, cl, id, client.UpdateOptions{Engine: e})
}

// networkOf is the network's layer of an access for its mode (nil: no
// rules, or the state cannot be read); the lists' content is not looked
// at.
func networkOf(cl *client.Client) *routing.Network {
	nr, err := cl.NetworkRules()
	if err != nil || nr.Rules == nil {
		return nil
	}
	return &routing.Network{Mode: nr.Rules.Mode}
}

// runningEngine is this core's engine if it runs access id.
func (c *Core) runningEngine(id string) *engine.Engine {
	if id != c.runningAccess() {
		return nil
	}
	return c.vpn.RunningWith(vpnhost.SourceEnrolled)
}

// fetchNew downloads at once the enabled lists of a routing.set that have
// no content yet (a new list by URL, a preset without a snapshot), in the
// background; routing.updated tells when they are done.
func (c *Core) fetchNew(cl *client.Client, id string, info *routingInfo) {
	var ids []string
	for i, l := range info.Device.Lists {
		if l.Enabled && l.Source != routing.SourceFile && l.Error == routing.ListNotLoaded && !l.Loading {
			ids = append(ids, l.ID)
			info.Device.Lists[i].Loading = true
		}
	}
	// The network's lists without content, while the mode applies them.
	if info.Network != nil && info.ModeEffective != routing.ModeAll {
		for i, l := range info.Network.Lists {
			if l.Source != model.RoutingSourceInline && l.Error == routing.ListNotLoaded && !l.Loading {
				ids = append(ids, client.NetworkListPrefix+l.ID)
				info.Network.Lists[i].Loading = true
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	release := c.accesses.HoldLoading(cl, ids)
	ctx := c.d.Context()
	go c.updateLists(ctx, cl, id, client.UpdateOptions{IDs: ids, Engine: c.runningEngine(id), Done: release})
}

// updateLists runs an update of access id's lists with its events: the
// lists it downloads (routing.updating), how each went (routing.updated);
// changed content goes to the running engine the way routing.set does.
func (c *Core) updateLists(ctx context.Context, cl *client.Client, id string, opts client.UpdateOptions) ([]listResult, error) {
	opts.Started = func(ids []string) {
		c.d.Emit("routing.updating", map[string]any{"id": id, "lists": ids})
	}
	res, err := c.accesses.UpdateLists(ctx, cl, opts)
	if err != nil {
		return nil, err
	}
	out := make([]listResult, len(res))
	changed := false
	for i, r := range res {
		out[i] = listResult{ID: r.ID, Updated: r.Updated, Error: r.Failure}
		changed = changed || r.Updated
	}
	if len(res) > 0 {
		c.d.Emit("routing.updated", map[string]any{"id": id, "lists": out})
	}
	if changed {
		c.routingChanged(id, cl)
	}
	return out, nil
}
