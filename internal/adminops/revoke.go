package adminops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"kvn/internal/adminlink"
	"kvn/internal/model"
	"kvn/internal/state"
)

// Revoking an admin key (docs/ADMINS.md, 5.1). Records are one per entity,
// the newest wins, so "what the key signed" is every entity whose latest
// version it signed: created by it or only changed by it (docs/ADMINS.md,
// 2.1). Without discard all of it is re-signed by the root key; with
// discard, only what the owner keeps (by default the servers, and always
// the service records); the rest disappears from every server, people and
// devices the key only changed too. Its admin_info records are never
// re-signed (the root key does not vouch for what another key said about
// keys); the root key signs the tombstone of the key's own admin_info.

// Groups of a revocation plan.
const (
	RevokeServers = "servers" // node records: kept by default
	RevokePeople  = "people"  // clients and their policies
	RevokeDevices = "devices"
	RevokeService = "service" // cluster, peering, server_ssh, routing: always kept
	RevokeAdmins  = "admins"  // admin_info: never kept
	RevokeOther   = "other"   // kinds this version does not know
)

// RevokeItem is a record the revoked key signed.
type RevokeItem struct {
	// Ref is "kind/id", what the keep list of AdminRevoke names.
	Ref   string `json:"ref"`
	Group string `json:"group"`
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	// Name of the entity (a server, person, device), if known; Client is
	// the person of a device.
	Name   string `json:"name,omitempty"`
	Client string `json:"client,omitempty"`
	// Deleted: the key's version is a deletion (a removed server or
	// device).
	Deleted bool `json:"deleted"`
	// Keep: re-signed by default; Choice: the owner may change it (with
	// discard, not for the service and admins groups).
	Keep   bool `json:"keep"`
	Choice bool `json:"choice"`
	// Needs are the refs of other items that are kept with this one: the
	// person of a device, the limits of a person (the servers refuse a
	// device without its person).
	Needs []string `json:"needs,omitempty"`
}

// RevokePlan is what revoking a key would do (the revocation screen).
type RevokePlan struct {
	Key         string `json:"key"`
	Name        string `json:"name,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Discard     bool   `json:"discard"`
	// SSH: the key may log in to the servers (a co-owner): its line goes
	// from every server this home logs in to.
	SSH   bool         `json:"ssh"`
	Items []RevokeItem `json:"items"`
}

var revokeGroupOrder = []string{RevokeServers, RevokePeople, RevokeDevices, RevokeService, RevokeAdmins, RevokeOther}

func revokeGroup(kind string) string {
	switch kind {
	case model.KindNode:
		return RevokeServers
	case model.KindClient, model.KindPolicy:
		return RevokePeople
	case model.KindDevice:
		return RevokeDevices
	case model.KindCluster, model.KindPeering, model.KindServerSSH, model.KindRouting:
		return RevokeService
	case model.KindAdminInfo:
		return RevokeAdmins
	}
	return RevokeOther
}

// revokePlan describes what revoking id would do with the records of rep.
func revokePlan(rep *state.Replica, id string, discard bool) *RevokePlan {
	v, _ := model.NewView(rep)
	p := &RevokePlan{Key: id, Fingerprint: adminlink.Fingerprint(id), Discard: discard, SSH: adminSSHLines(rep)[id] != "", Items: []RevokeItem{}}
	if d := adminInfos(rep)[id]; d != nil {
		p.Name = d.Name
	}
	for _, r := range rep.AuthoredBy(state.KeyID(id)) {
		it := RevokeItem{Ref: r.Kind + "/" + r.ID, Group: revokeGroup(r.Kind), Kind: r.Kind, ID: r.ID, Deleted: r.Deleted}
		switch r.Kind {
		case model.KindNode:
			if n := v.Nodes[r.ID]; n != nil {
				it.Name = n.Name
			} else if ts, _ := model.DecodeNodeTombstone(r); ts != nil {
				it.Name = ts.Name
			}
		case model.KindClient:
			if c := v.Clients[r.ID]; c != nil {
				it.Name = c.Name
				if c.PolicyID != "" {
					it.Needs = append(it.Needs, model.KindPolicy+"/"+c.PolicyID)
				}
			}
		case model.KindPolicy:
			if pol := v.Policies[r.ID]; pol != nil {
				it.Name = pol.Name
			}
		case model.KindDevice:
			cid := v.RevokedDevices[r.ID]
			if d := v.Devices[r.ID]; d != nil {
				it.Name, cid = d.Name, d.ClientID
			}
			if c := v.Clients[cid]; c != nil {
				it.Client = c.Name
			}
			if !r.Deleted && cid != "" {
				it.Needs = append(it.Needs, model.KindClient+"/"+cid)
			}
		case model.KindAdminInfo:
			var d model.AdminDetails
			if json.Unmarshal(r.Payload, &d) == nil {
				it.Name = d.Name
			}
		}
		switch it.Group {
		case RevokeAdmins:
		case RevokeService:
			it.Keep = true
		default:
			it.Keep = !discard || it.Group == RevokeServers
			it.Choice = discard
		}
		p.Items = append(p.Items, it)
	}
	// Only the needs among the items: the others are not the key's.
	in := map[string]bool{}
	for _, it := range p.Items {
		in[it.Ref] = true
	}
	for i := range p.Items {
		p.Items[i].Needs = slices.DeleteFunc(p.Items[i].Needs, func(ref string) bool { return !in[ref] })
		if len(p.Items[i].Needs) == 0 {
			p.Items[i].Needs = nil
		}
	}
	slices.SortStableFunc(p.Items, func(x, y RevokeItem) int {
		if d := slices.Index(revokeGroupOrder, x.Group) - slices.Index(revokeGroupOrder, y.Group); d != 0 {
			return d
		}
		return strings.Compare(x.Name+"\x00"+x.Ref, y.Name+"\x00"+y.Ref)
	})
	return p
}

// AdminRevokePlan describes what AdminRevoke would do (needs the root key;
// syncs with the servers first, as the revocation will).
func (a *Admin) AdminRevokePlan(ctx context.Context, id string, discard bool) (*RevokePlan, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.revokable(id); err != nil {
		return nil, err
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id, err = checkRevocable(c.rep, id)
	if err != nil {
		return nil, err
	}
	return revokePlan(c.rep, id, discard), nil
}

// revokable checks that this home holds the root key and ref is not it
// (the caller holds a.mu).
func (a *Admin) revokable(ref string) error {
	_, clusterID, err := a.requireRoot("revoking an admin key")
	if err != nil {
		return err
	}
	if ref == clusterID {
		return errRootKey
	}
	return nil
}

var errRootKey = errorf(CodeRootKey, "that is the cluster root key; it cannot be revoked (to exclude it, recover the servers with \"kvn admin recover\", which moves them to a new root key)")

// checkRevocable resolves ref (a key ID or name) to a live admin key.
func checkRevocable(rep *state.Replica, ref string) (string, error) {
	id, err := findAdmin(rep, ref)
	if err != nil {
		return "", err
	}
	if id == rep.ClusterID() {
		return "", errRootKey
	}
	return id, checkGrant(rep, id)
}

func checkGrant(rep *state.Replica, id string) error {
	g, ok := rep.Get(state.KindAdmin, id)
	switch {
	case !ok:
		return errorf(CodeNotFound, "no admin key %s", id)
	case g.Deleted:
		return errorf(CodeAlreadyRevoked, "admin key %s is already revoked", id)
	}
	return nil
}

// AdminRevokeResult lists what a revocation re-signed or dropped, and
// where the key's server login was taken away.
type AdminRevokeResult struct {
	Key     string `json:"key"`
	Discard bool   `json:"discard"`
	// Records: everything the key signed ("kind/id", "deletion of
	// kind/id"); Kept: those re-signed by the root key, Dropped: the
	// others (refs "kind/id").
	Records []string `json:"records"`
	Kept    []string `json:"kept"`
	Dropped []string `json:"dropped"`
	// SSH: the key could log in to the servers (a co-owner). SSHRemoved:
	// the servers where its line is gone now; SSHPending: the other
	// servers of the network, where it goes at the next login over SSH of
	// an admin with server login (not reachable over SSH from here, or not
	// this home's).
	SSH        bool              `json:"ssh"`
	SSHRemoved []string          `json:"ssh_removed"`
	SSHPending []string          `json:"ssh_pending"`
	SSHServers []SSHServerResult `json:"ssh_servers"`
}

// AdminRevoke revokes an admin key (needs the root key). Without discard,
// what it signed is re-signed with the root key; with discard, only the
// records in keep ("kind/id" of RevokePlan items that offer a choice; nil:
// the plan's defaults, the servers) and the service records. The key
// cannot be granted again. Then its SSH key is removed from the servers
// this home logs in to.
func (a *Admin) AdminRevoke(ctx context.Context, id string, discard bool, keep []string) (*AdminRevokeResult, error) {
	if !discard && keep != nil {
		return nil, errorf(CodeBadRequest, "keep is for a revocation with discard (without it everything is kept)")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.revokable(id); err != nil {
		return nil, err
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id, err = checkRevocable(c.rep, id)
	if err != nil {
		return nil, err
	}
	plan := revokePlan(c.rep, id, discard)
	byRef := map[string]RevokeItem{}
	for _, it := range plan.Items {
		byRef[it.Ref] = it
	}
	kept := map[string]bool{}
	for _, it := range plan.Items {
		kept[it.Ref] = it.Keep
	}
	if keep != nil {
		for ref, it := range byRef {
			if it.Choice {
				kept[ref] = false
			}
		}
		for _, ref := range keep {
			it, ok := byRef[ref]
			switch {
			case !strings.Contains(ref, "/"):
				return nil, errorf(CodeBadRequest, "keep: %q is not kind/id", ref)
			case !ok:
				// Changed by someone else since the plan: not the key's
				// any more, nothing to keep.
				c.logf("keep: %s is not signed by %s (any more)", ref, id)
			case !it.Choice:
				return nil, errorf(CodeBadRequest, "keep: %s cannot be chosen (%s records are %s)", ref, it.Group, map[bool]string{true: "always kept", false: "never kept"}[it.Keep])
			default:
				kept[ref] = true
			}
		}
	}
	// What a kept record needs is kept too (twice: a device needs its
	// person, the person its limits).
	for range 2 {
		for _, it := range plan.Items {
			if !kept[it.Ref] {
				continue
			}
			for _, n := range it.Needs {
				if !kept[n] {
					kept[n] = true
					c.logf("keeping %s too: %s needs it", n, it.Ref)
				}
			}
		}
	}
	recs, err := c.rep.PlanRevokeKeep(c.priv, state.KeyID(id), func(r state.Record) bool { return kept[r.Kind+"/"+r.ID] })
	if err != nil {
		return nil, err
	}
	// The tombstone of the key's description, signed by the root: the
	// name and platform stay for the list, the SSH key goes.
	d := model.AdminDetails{}
	if cur := adminInfos(c.rep)[id]; cur != nil {
		d = *cur
	}
	d.SSHKey = ""
	body, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	info := state.Record{Kind: model.KindAdminInfo, ID: id, Version: c.rep.Clock.Now(), Deleted: true, Payload: body}
	info.Sign(c.priv)
	recs = append(recs[:1], append([]state.Record{info}, recs[1:]...)...)

	res := &AdminRevokeResult{Key: id, Discard: discard, Records: []string{}, Kept: []string{}, Dropped: []string{}, SSH: plan.SSH,
		SSHRemoved: []string{}, SSHPending: []string{}, SSHServers: []SSHServerResult{}}
	c.logf("revoking admin key %s:", id)
	for _, r := range c.rep.AuthoredBy(state.KeyID(id)) {
		ref := r.Kind + "/" + r.ID
		what := ref
		if r.Deleted {
			what = "deletion of " + what
		}
		res.Records = append(res.Records, what)
		if kept[ref] {
			res.Kept = append(res.Kept, ref)
			c.logf("  re-sign %s", what)
		} else {
			res.Dropped = append(res.Dropped, ref)
			c.logf("  drop %s", what)
		}
	}
	if _, errs := c.rep.ApplyAll(recs); len(errs) > 0 {
		return nil, fmt.Errorf("revocation rejected locally: %v", errs[0])
	}
	if err := c.commit(ctx, recs...); err != nil {
		return nil, err
	}

	// Its server login (docs/ADMINS.md, 5.1): the line goes from every
	// server this home logs in to, now; from the others at the next login
	// of an admin with server login.
	// A key without server login (a helper) has no line to take off: no
	// SSH at all (a line left by some other way goes at the next login
	// anyway, as every login syncs the lines).
	if !res.SSH || !c.a.Home.HasClusterSSH() {
		return res, nil
	}
	res.SSHServers = a.syncKeysOn(ctx, sshServers(c.servers), c.rep)
	done := map[string]bool{}
	for _, r := range res.SSHServers {
		if r.OK {
			res.SSHRemoved = append(res.SSHRemoved, r.Server)
			done[r.Server] = true
		}
	}
	for _, s := range c.all() {
		if !done[s.Name] {
			res.SSHPending = append(res.SSHPending, s.Name)
		}
	}
	for _, name := range res.SSHPending {
		c.logf("  %s: the key's server login is still there; it goes at the next login over SSH of an admin with server login", name)
	}
	return res, nil
}
