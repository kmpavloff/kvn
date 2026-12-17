package adminops

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"sort"
	"time"

	"kvn/internal/adminlink"
	"kvn/internal/model"
	"kvn/internal/state"
)

// usage merges the traffic counters of every connected server. Counters
// are grow-only, so merging replicated copies takes the maximum.
func (c *cluster) usage(ctx context.Context) *state.UsageSet {
	set := state.NewUsageSet()
	// A node removed as compromised counts for nobody, even where an
	// agent before M3.5 still holds its counters (docs/M3.md, 7.3).
	view, _ := model.NewView(c.rep)
	for _, s := range c.sessions {
		resp, err := s.API.Usage(ctx)
		if err != nil {
			c.logf("warning: %s: usage: %v", s.Server.Name, err)
			continue
		}
		for _, u := range resp.Entries {
			if _, bad := view.CompromisedNodes[u.Node]; bad {
				continue
			}
			set.Merge(u.UsageKey, u.Usage)
		}
	}
	return set
}

// UsageRow is the traffic of one device on one node in one period.
type UsageRow struct {
	Period     string `json:"period"`
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Node       string `json:"node"`
	Up         uint64 `json:"up"`
	Down       uint64 `json:"down"`
}

// Usage returns the traffic of every device in period (YYYY-MM; ""
// means this month), sorted by client name, device and node. It fails if
// no server is reachable.
func (a *Admin) Usage(ctx context.Context, period string) ([]UsageRow, error) {
	if period == "" {
		period = model.Period(time.Now())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if len(c.sessions) == 0 && len(c.all()) > 0 {
		return nil, errorf(CodeServerUnreachable, "no server reachable")
	}
	v := c.view()
	nodeName := map[string]string{}
	for id, n := range v.Nodes {
		nodeName[id] = n.Name
	}
	for id, t := range v.RemovedNodes {
		if t.Name != "" {
			nodeName[id] = t.Name + " (removed)"
		}
	}
	rows := []UsageRow{}
	for k, u := range c.usage(ctx).Snapshot() {
		if k.Period != period {
			continue
		}
		r := UsageRow{Period: k.Period, DeviceID: k.Device, Node: k.Node, Up: u.Up, Down: u.Down}
		if n, ok := nodeName[k.Node]; ok {
			r.Node = n
		}
		if d, ok := v.Devices[k.Device]; ok {
			r.DeviceName, r.ClientID = d.Name, d.ClientID
			if cl, ok := v.Clients[d.ClientID]; ok {
				r.ClientName = cl.Name
			}
		} else {
			r.DeviceName = "(deleted)"
			if cid, ok := v.RevokedDevices[k.Device]; ok {
				r.ClientID = cid
				if cl, ok := v.Clients[cid]; ok {
					r.ClientName = cl.Name
				}
			}
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ClientName != rows[j].ClientName {
			return rows[i].ClientName < rows[j].ClientName
		}
		if rows[i].DeviceID != rows[j].DeviceID {
			return rows[i].DeviceID < rows[j].DeviceID
		}
		return rows[i].Node < rows[j].Node
	})
	return rows, nil
}

// AdminInfo is an admin key of the cluster.
type AdminInfo struct {
	ID      string `json:"id"`
	Root    bool   `json:"root"`
	Revoked bool   `json:"revoked"`
	// Self: the key of this home.
	Self bool `json:"self"`
	// Name, Platform and GrantedAt come from the key's admin_info record
	// signed by the root key (empty: none, e.g. a key granted before them).
	Name      string     `json:"name,omitempty"`
	Platform  string     `json:"platform,omitempty"`
	GrantedAt *time.Time `json:"granted_at,omitempty"`
	// Fingerprint is the key ID in groups, as people compare it.
	Fingerprint string `json:"fingerprint"`
	// SSH: the key may log in to the servers (the root key; another key
	// whose admin_info carries an SSH key).
	SSH bool `json:"ssh"`
}

// AdminList lists the cluster's admin keys (syncs with the servers).
func (a *Admin) AdminList(ctx context.Context) ([]AdminInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return adminList(c.rep, c.priv), nil
}

func adminList(rep *state.Replica, priv ed25519.PrivateKey) []AdminInfo {
	me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
	infos := adminInfos(rep)
	out := []AdminInfo{}
	for _, x := range model.Admins(rep) {
		ai := AdminInfo{ID: x.ID, Root: x.Root, Revoked: x.Revoked, Self: x.ID == me, Fingerprint: adminlink.Fingerprint(x.ID), SSH: x.Root}
		if d := infos[x.ID]; d != nil {
			ai.Name, ai.Platform = d.Name, d.Platform
			if !d.GrantedAt.IsZero() {
				t := d.GrantedAt
				ai.GrantedAt = &t
			}
			if !x.Root && !x.Revoked && d.SSHKey != "" {
				ai.SSH = true
			}
		}
		out = append(out, ai)
	}
	return out
}

// AdminRevokeResult lists what a revocation re-signed or dropped.
type AdminRevokeResult struct {
	Key     string   `json:"key"`
	Discard bool     `json:"discard"`
	Records []string `json:"records"`
}

// AdminRevoke revokes an admin key (needs the root key): what it signed is
// re-signed with the root key, or dropped with discard. The key cannot be
// granted again.
func (a *Admin) AdminRevoke(ctx context.Context, id string, discard bool) (*AdminRevokeResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	priv, err := a.Home.AdminKey()
	if err != nil {
		return nil, err
	}
	cfg, err := a.Home.Config()
	if err != nil {
		return nil, err
	}
	if me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))); me != cfg.ClusterID {
		return nil, errorf(CodeNotRoot, "revoking an admin key needs the cluster root key (%s); this home holds admin key %s", cfg.ClusterID, me)
	}
	if id == cfg.ClusterID {
		return nil, errorf(CodeRootKey, "that is the cluster root key; it cannot be revoked (to exclude it, recover the servers with \"kvn admin recover\", which moves them to a new root key)")
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	authored := c.rep.AuthoredBy(state.KeyID(id))
	plan, err := c.rep.PlanRevoke(c.priv, state.KeyID(id), discard)
	if err != nil {
		return nil, err
	}
	// Descriptions of admin keys (admin_info) count only from the root key
	// (docs/ADMINS.md, 4.5): one the revoked key wrote is dropped, never
	// re-signed, or the root key would vouch for what that key claimed.
	plan = append(plan[:1], slices.DeleteFunc(plan[1:], func(r state.Record) bool { return r.Kind == model.KindAdminInfo })...)
	res := &AdminRevokeResult{Key: id, Discard: discard, Records: []string{}}
	c.logf("revoking admin key %s:", id)
	for _, r := range authored {
		what := r.Kind + "/" + r.ID
		if r.Deleted {
			what = "deletion of " + what
		}
		res.Records = append(res.Records, what)
		if discard || r.Kind == model.KindAdminInfo {
			c.logf("  drop %s", what)
		} else {
			c.logf("  re-sign %s", what)
		}
	}
	if _, errs := c.rep.ApplyAll(plan); len(errs) > 0 {
		return nil, fmt.Errorf("revocation rejected locally: %v", errs[0])
	}
	if err := c.commit(ctx, plan...); err != nil {
		return nil, err
	}
	return res, nil
}
