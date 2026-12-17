package adminops

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// Second admin devices, the main device's side (docs/ADMINS.md, 3): the
// root key makes a one-time admin invite (AdminPair: a kvn://a/ link with
// what the new device needs to reach up to three nodes inside VLESS and a
// pairing secret), the new device answers with a request (kvn://r/: its own
// admin key, its name, a code made with the secret), and the root key
// checks the code and grants the key (AdminGrant: the admin grant and an
// admin_info record with the name, delivered like any change). The new
// device's side is join.go.

const (
	// DefaultPairTTL is how long an admin invite stays usable.
	DefaultPairTTL = time.Hour
	// MaxPairTTL bounds it.
	MaxPairTTL = 24 * time.Hour
	// pairingKeep is how long an admin invite is remembered after it
	// expired, so that a late request gets pairing_expired or
	// pairing_used rather than pairing_invalid.
	pairingKeep = 24 * time.Hour
)

// pairing is an admin invite this home made (pairings.json). The secret
// never leaves the home except in the invite link.
type pairing struct {
	ID        string    `json:"id"`
	Secret    []byte    `json:"secret"`
	ExpiresAt time.Time `json:"expires_at"`
	SSH       bool      `json:"ssh,omitempty"`
	Name      string    `json:"name,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// UsedBy is the admin key granted with it ("": not used).
	UsedBy string `json:"used_by,omitempty"`
}

// loadPairings reads the admin invites, without those forgotten by now.
func (a *Admin) loadPairings(now time.Time) ([]pairing, error) {
	var list []pairing
	if err := a.Home.Pairings(&list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return slices.DeleteFunc(list, func(p pairing) bool { return now.After(p.ExpiresAt.Add(pairingKeep)) }), nil
}

func (a *Admin) savePairings(list []pairing) error {
	if list == nil {
		list = []pairing{}
	}
	return a.Home.SavePairings(list)
}

// requireRoot returns the home's configuration and admin key if the key
// is the cluster root key (the caller holds a.mu).
func (a *Admin) requireRoot(what string) (ed25519.PrivateKey, string, error) {
	priv, err := a.Home.AdminKey()
	if err != nil {
		return nil, "", err
	}
	cfg, err := a.Home.Config()
	if err != nil {
		return nil, "", err
	}
	if me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))); me != cfg.ClusterID {
		return nil, "", errorf(CodeNotRoot, "%s needs the cluster root key (%s); this home holds admin key %s", what, cfg.ClusterID, me)
	}
	return priv, cfg.ClusterID, nil
}

// PairRequest asks for an admin invite.
type PairRequest struct {
	// Name suggests the new device's name (it may change it).
	Name string
	// SSH offers server login: a co-owner (docs/ADMINS.md 4.2), who logs
	// in to the servers with its own SSH key and can take over as the main
	// device; without it, a helper (management inside VLESS only).
	SSH bool
	// TTL is the invite's lifetime (default DefaultPairTTL).
	TTL time.Duration
}

// PairResult is a new admin invite. The link holds the pairing secret: it
// is shown to the user (QR code, share), never logged.
type PairResult struct {
	PairingID string    `json:"pairing_id"`
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
	SSH       bool      `json:"ssh"`
	// Nodes names the servers in the link (they answered inside VLESS).
	Nodes []string `json:"nodes"`
}

// AdminPair makes a one-time admin invite (needs the root key). It syncs
// with the servers and puts into the link up to three nodes that answered
// inside VLESS.
func (a *Admin) AdminPair(ctx context.Context, req PairRequest) (*PairResult, error) {
	if req.TTL == 0 {
		req.TTL = DefaultPairTTL
	}
	if req.TTL < time.Minute || req.TTL > MaxPairTTL {
		return nil, errorf(CodeBadRequest, "the invite's lifetime must be between 1 minute and %s", MaxPairTTL)
	}
	if req.Name != "" && !adminlink.ValidName(req.Name) {
		return nil, errorf(CodeBadRequest, "name must be 1-%d bytes of text without control characters", adminlink.MaxNameLen)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	priv, _, err := a.requireRoot("inviting an admin device")
	if err != nil {
		return nil, err
	}
	if req.SSH && !a.Home.HasClusterSSH() {
		return nil, errNoSSHKey("offering server login")
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if len(c.all()) == 0 {
		return nil, errorf(CodeNoServers, "no servers yet: add one with \"kvn server add\" first")
	}
	if len(c.sessions) == 0 {
		return nil, errorf(CodeServerUnreachable, "no server is reachable: the new device could not be checked against them")
	}
	v := c.view()
	if v.Peering == nil {
		return nil, errorf(CodeServerUnreachable, "the cluster has no peering record yet; try again")
	}
	nodes, names := pairNodes(ctx, c, v)
	if len(nodes) == 0 {
		return nil, errorf(CodeAgentTooOld, "no server answers inside VLESS (the agents are older than M3.6, or their VPN port does not answer from here); update them with \"kvn server upgrade --all\"")
	}
	clusterName := v.ClusterName
	if clusterName == "" {
		if cfg, err := a.Home.Config(); err == nil {
			clusterName = cfg.ClusterName
		}
	}
	now := time.Now()
	p := pairing{ID: adminlink.NewPairingID(), Secret: adminlink.NewSecret(), ExpiresAt: now.Add(req.TTL).Truncate(time.Second).UTC(),
		SSH: req.SSH, Name: req.Name, CreatedAt: now.UTC()}
	inv := &adminlink.Invite{RootKey: priv.Public().(ed25519.PublicKey), PairingID: p.ID, Secret: p.Secret, ExpiresAt: p.ExpiresAt,
		SSH: p.SSH, ClusterName: adminlink.CleanName(clusterName), DeviceName: req.Name, PeerUUID: v.Peering.VLESSUUID, Nodes: nodes}
	link, err := inv.Encode()
	if err != nil {
		return nil, err
	}
	list, err := a.loadPairings(now)
	if err != nil {
		return nil, err
	}
	if err := a.savePairings(append(list, p)); err != nil {
		return nil, err
	}
	return &PairResult{PairingID: p.ID, Link: link, ExpiresAt: p.ExpiresAt, SSH: p.SSH, Nodes: names}, nil
}

// pairNodes picks the nodes of an admin invite (docs/ADMINS.md, 3.2): up
// to adminlink.MaxNodes connected ones that serve the admin API inside
// VLESS (reached that way now, or, where it was not tried, announcing it),
// active ones first, then by node ID.
func pairNodes(ctx context.Context, c *cluster, v *model.View) ([]adminlink.Node, []string) {
	type cand struct {
		id     string
		active bool
	}
	var cands []cand
	for _, s := range c.sessions {
		n := v.Nodes[s.Server.NodeID]
		if n == nil || n.VLESS == nil || len(n.VLESS.ShortIDs) == 0 {
			continue
		}
		if s.Path != PathVLESS {
			if s.VLESSError != "" {
				continue // tried inside VLESS, and it failed
			}
			info, err := s.API.Info(ctx)
			if err != nil || !info.Has(agentapi.FeatureAdminVLESS) {
				continue
			}
		}
		cands = append(cands, cand{s.Server.NodeID, n.Status == model.NodeActive})
	}
	slices.SortFunc(cands, func(x, y cand) int {
		if x.active != y.active {
			if x.active {
				return -1
			}
			return 1
		}
		return strings.Compare(x.id, y.id)
	})
	var out []adminlink.Node
	var names []string
	for _, x := range cands {
		if len(out) == adminlink.MaxNodes {
			break
		}
		n := v.Nodes[x.id]
		fp := n.VLESS.Fingerprint
		if fp == "chrome" {
			fp = ""
		}
		ln := adminlink.Node{ID: x.id}
		ln.Address, ln.Port, ln.PublicKey, ln.ShortID, ln.SNI, ln.Fingerprint = n.Address, n.VLESS.Port, n.VLESS.PublicKey, n.VLESS.ShortIDs[0], n.VLESS.SNI, fp
		if err := ln.Node.Validate(); err != nil {
			c.logf("warning: %s cannot be put into an admin invite: %v", n.Name, err)
			continue
		}
		out = append(out, ln)
		names = append(names, n.Name)
	}
	return out, names
}

// PairingInfo is an admin invite waiting for its request.
type PairingInfo struct {
	PairingID string    `json:"pairing_id"`
	ExpiresAt time.Time `json:"expires_at"`
	SSH       bool      `json:"ssh"`
	Name      string    `json:"name,omitempty"`
}

// AdminPairings lists the admin invites that can still be used (no
// network).
func (a *Admin) AdminPairings(ctx context.Context) ([]PairingInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.Home.Initialized() {
		return nil, errorf(CodeNotInitialized, "no cluster yet")
	}
	now := time.Now()
	list, err := a.loadPairings(now)
	if err != nil {
		return nil, err
	}
	out := []PairingInfo{}
	for _, p := range list {
		if p.UsedBy == "" && now.Before(p.ExpiresAt) {
			out = append(out, PairingInfo{PairingID: p.ID, ExpiresAt: p.ExpiresAt, SSH: p.SSH, Name: p.Name})
		}
	}
	return out, nil
}

// AdminPairCancel cancels an admin invite that has not been used: a
// request made from it is refused (pairing_invalid).
func (a *Admin) AdminPairCancel(ctx context.Context, id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.Home.Initialized() {
		return errorf(CodeNotInitialized, "no cluster yet")
	}
	list, err := a.loadPairings(time.Now())
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(p pairing) bool { return p.ID == id && p.UsedBy == "" })
	if i < 0 {
		return errorf(CodeNotFound, "no unused admin invite %q", id)
	}
	return a.savePairings(slices.Delete(list, i, i+1))
}

// checkRequest checks an admin request against this home's admin invites
// and its records (rep): the link, the cluster, the invite (its code,
// one-time use, expiry) and the key (not granted or revoked already). It
// returns the request, the invites and the index of its invite.
func (a *Admin) checkRequest(clusterID string, rep *state.Replica, link string, now time.Time) (*adminlink.Request, []pairing, int, error) {
	req, err := adminlink.ParseRequest(link)
	if err != nil {
		return nil, nil, -1, errorf(CodePairingInvalid, "not a valid admin request: %v", err)
	}
	if req.ClusterID != clusterID {
		return req, nil, -1, errorf(CodePairingInvalid, "the request is for network %s, not this one (%s)", req.ClusterID, clusterID)
	}
	list, err := a.loadPairings(now)
	if err != nil {
		return req, nil, -1, err
	}
	i := slices.IndexFunc(list, func(p pairing) bool { return p.ID == req.PairingID })
	switch {
	case i < 0:
		return req, list, i, errorf(CodePairingInvalid, "this device has no admin invite %s (never made here, or cancelled)", req.PairingID)
	case !req.Verify(list[i].Secret):
		return req, list, i, errorf(CodePairingInvalid, "the request was not made from admin invite %s (its code does not match)", req.PairingID)
	case list[i].UsedBy != "":
		return req, list, i, errorf(CodePairingUsed, "admin invite %s was used already (by key %s); make a new one", req.PairingID, list[i].UsedBy)
	case !now.Before(list[i].ExpiresAt):
		return req, list, i, errorf(CodePairingExpired, "admin invite %s expired at %s; make a new one", req.PairingID, list[i].ExpiresAt.Local().Format("2006-01-02 15:04"))
	}
	id := req.KeyID()
	if id == clusterID {
		return req, list, i, errorf(CodePairingInvalid, "the request names the cluster root key")
	}
	if g, ok := rep.Get(state.KindAdmin, id); ok {
		if g.Deleted {
			return req, list, i, errorf(CodeAlreadyRevoked, "admin key %s was revoked; a revoked key is never granted again: the device must start over with a new invite", id)
		}
		return req, list, i, errorf(CodeAlreadyAdmin, "admin key %s is an admin already", id)
	}
	return req, list, i, nil
}

// RequestInfo is what an admin request says, checked without the network
// (the confirmation screen).
type RequestInfo struct {
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	KeyID       string `json:"key_id"`
	Fingerprint string `json:"fingerprint"`
	// SSH: the device would get server login (a co-owner): its invite
	// offered it and the request carries the device's SSH key.
	SSH       bool   `json:"ssh"`
	PairingID string `json:"pairing_id"`
	// Valid: AdminGrant would accept it now; otherwise Error is the code
	// it would fail with and Message why.
	Valid   bool   `json:"valid"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// AdminInspectRequest checks an admin request for the confirmation
// screen (needs the root key; no network). A link that is not a request
// at all fails with pairing_invalid.
func (a *Admin) AdminInspectRequest(ctx context.Context, link string) (*RequestInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, clusterID, err := a.requireRoot("granting an admin key")
	if err != nil {
		return nil, err
	}
	rep, err := a.Home.Replica()
	if err != nil {
		return nil, err
	}
	req, list, i, err := a.checkRequest(clusterID, rep, link, time.Now())
	if req == nil || err != nil && CodeOf(err) == "" {
		return nil, err
	}
	out := &RequestInfo{Name: req.Name, Platform: req.Platform, KeyID: req.KeyID(), Fingerprint: req.Fingerprint(),
		PairingID: req.PairingID, Valid: err == nil, SSH: i >= 0 && list[i].SSH && req.SSHKey != nil}
	if err != nil {
		out.Error, out.Message = CodeOf(err), err.Error()
	}
	return out, nil
}

// GrantResult is a granted admin key.
type GrantResult struct {
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	// SSH: the device got server login (a co-owner).
	SSH bool `json:"ssh"`
	// SSHServers: the servers this home logs in to, where the device's SSH
	// key was authorized (OK) or not yet (Error: it is, at the next
	// operation over SSH there of any admin with server login).
	SSHServers []SSHServerResult `json:"ssh_servers"`
}

// SSHServerResult is what happened on one server to the admin SSH keys
// in root's authorized_keys: OK, they follow the records now (Added and
// Removed lines), or Error says why not (not reachable over SSH, ...).
type SSHServerResult struct {
	Server  string `json:"server"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
}

// AdminGrant grants the admin key of a request (needs the root key): after
// checking it (checkRequest) and syncing, it signs the grant and the key's
// admin_info record (name, platform and, for a co-owner, the device's SSH
// key), marks the invite used and delivers both like any change. A
// co-owner's SSH key is then authorized on every server this home logs in
// to. name, if set, replaces the device's own name.
func (a *Admin) AdminGrant(ctx context.Context, link, name string) (*GrantResult, error) {
	if name != "" && !adminlink.ValidName(name) {
		return nil, errorf(CodeBadRequest, "name must be 1-%d bytes of text without control characters", adminlink.MaxNameLen)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, clusterID, err := a.requireRoot("granting an admin key")
	if err != nil {
		return nil, err
	}
	// Refuse a bad request before going to the network.
	rep, err := a.Home.Replica()
	if err != nil {
		return nil, err
	}
	if _, _, _, err := a.checkRequest(clusterID, rep, link, time.Now()); err != nil {
		return nil, err
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	// Again with what the servers hold (a grant or a revocation of the key
	// made elsewhere).
	req, list, i, err := a.checkRequest(clusterID, c.rep, link, time.Now())
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = req.Name
	}
	withSSH := list[i].SSH && req.SSHKey != nil
	switch {
	case list[i].SSH && req.SSHKey == nil:
		c.logf("the device asked for no server login: it manages the network inside VLESS only")
	case !list[i].SSH && req.SSHKey != nil:
		c.logf("the device offered an SSH key, but its invite offered no server login: it manages the network inside VLESS only")
	}
	d := model.AdminDetails{Name: name, Platform: req.Platform, GrantedAt: time.Now().UTC()}
	if withSSH {
		if d.SSHKey, err = deviceSSHLine(req.SSHKey, req.KeyID()); err != nil {
			return nil, errorf(CodePairingInvalid, "the SSH key of the request: %v", err)
		}
		if !a.Home.HasClusterSSH() {
			return nil, errNoSSHKey("granting server login")
		}
	}
	grant, err := c.rep.SignGrant(c.priv, req.AdminKey)
	if err != nil {
		return nil, err
	}
	if _, err := c.rep.Apply(grant); err != nil {
		return nil, err
	}
	info, err := c.sign(model.KindAdminInfo, req.KeyID(), d, false)
	if err != nil {
		return nil, err
	}
	recs := []state.Record{grant, info}
	if withSSH {
		// The new co-owner adds the root's line to the servers it
		// installs.
		r, err := c.rootSSHInfo()
		if err != nil {
			return nil, err
		}
		recs = append(recs, r...)
	}
	list[i].UsedBy = req.KeyID()
	if err := a.savePairings(list); err != nil {
		return nil, err
	}
	role := "a helper (management inside VLESS)"
	if withSSH {
		role = "a co-owner (management and server login)"
	}
	c.logf("granting admin access to %q (%s), key %s, as %s", name, req.Platform, req.Fingerprint(), role)
	if err := c.commit(ctx, recs...); err != nil {
		return nil, err
	}
	res := &GrantResult{Key: req.KeyID(), Fingerprint: req.Fingerprint(), Name: name, Platform: req.Platform, SSH: withSSH, SSHServers: []SSHServerResult{}}
	if withSSH {
		res.SSHServers = a.syncKeysOn(ctx, sshServers(c.servers), c.rep)
	}
	return res, nil
}

// sshServers are the servers of list this home logs in to.
func sshServers(list []admin.Server) []admin.Server {
	var out []admin.Server
	for _, s := range list {
		if s.Host != "" {
			out = append(out, s)
		}
	}
	return out
}

// adminInfos decodes the admin_info records the root key signed, by key
// ID: live ones, and the tombstones of revoked keys (their name and
// platform, never an SSH key). A record of another author is ignored:
// state lets any admin sign one, but only the root key describes admin
// keys (docs/ADMINS.md, 4.5). A name that is not valid is dropped (the
// root's own record may have none).
func adminInfos(rep *state.Replica) map[string]*model.AdminDetails {
	out := map[string]*model.AdminDetails{}
	root := state.KeyID(rep.ClusterID())
	for _, rec := range rep.Records() {
		if rec.Kind != model.KindAdminInfo || rec.Author != root {
			continue
		}
		var d model.AdminDetails
		if len(rec.Payload) > 0 && json.Unmarshal(rec.Payload, &d) != nil {
			continue
		}
		if !adminlink.ValidName(d.Name) {
			d.Name = ""
		}
		if !adminlink.ValidPlatform(d.Platform) {
			d.Platform = ""
		}
		if rec.Deleted {
			d.SSHKey = ""
		}
		out[rec.ID] = &d
	}
	return out
}

// findAdmin resolves an admin key by ID or unique name (of its admin_info
// record).
func findAdmin(rep *state.Replica, ref string) (string, error) {
	infos := adminInfos(rep)
	known := func(id string) bool { _, ok := rep.Get(state.KindAdmin, id); return ok || id == rep.ClusterID() }
	if known(ref) {
		return ref, nil
	}
	var id string
	for k, d := range infos {
		if d.Name != "" && d.Name == ref && known(k) {
			if id != "" {
				return "", errorf(CodeAmbiguous, "admin name %q is ambiguous; use the key ID", ref)
			}
			id = k
		}
	}
	if id == "" {
		return "", errorf(CodeNotFound, "no admin key %q", ref)
	}
	return id, nil
}

// AdminRename gives an admin key a new name (needs the root key): a new
// admin_info record. ref is the key ID or its current name.
func (a *Admin) AdminRename(ctx context.Context, ref, name string) (*AdminInfo, error) {
	if !adminlink.ValidName(name) {
		return nil, errorf(CodeBadRequest, "name must be 1-%d bytes of text without control characters", adminlink.MaxNameLen)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, _, err := a.requireRoot("naming admin keys"); err != nil {
		return nil, err
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id, err := findAdmin(c.rep, ref)
	if err != nil {
		return nil, err
	}
	if g, ok := c.rep.Get(state.KindAdmin, id); ok && g.Deleted {
		return nil, errorf(CodeAlreadyRevoked, "admin key %s is revoked", id)
	}
	d := model.AdminDetails{}
	if cur := adminInfos(c.rep)[id]; cur != nil {
		d = *cur
	} else if id == c.rep.ClusterID() && adminlink.ValidPlatform(a.Platform) {
		d.Platform = a.Platform
	}
	d.Name = name
	rec, err := c.sign(model.KindAdminInfo, id, d, false)
	if err != nil {
		return nil, err
	}
	if err := c.commit(ctx, rec); err != nil {
		return nil, err
	}
	for _, x := range adminList(c.rep, c.priv) {
		if x.ID == id {
			return &x, nil
		}
	}
	return nil, fmt.Errorf("admin key %s vanished", id)
}

// AdminLeave forgets the admin role on this device (docs/ADMINS.md, 5.2):
// the home directory is renamed to aside, nothing is deleted. It is meant
// for a device whose key was revoked or whose network moved to another
// root key; the device holding the root key leaves only with force (the
// network would have no root key left).
func (a *Admin) AdminLeave(ctx context.Context, aside string, force bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering || a.joining {
		return errorf(CodeBusy, "an operation on the admin data is running")
	}
	if !a.Home.Initialized() {
		if a.Home.JoinPending() {
			return errorf(CodeNotInitialized, "this device is not an admin yet; to stop joining, cancel the join")
		}
		return errorf(CodeNotInitialized, "this device is not an admin")
	}
	root := true // a home that cannot be read could hold the root key
	if priv, err := a.Home.AdminKey(); err == nil {
		if cfg, err := a.Home.Config(); err == nil {
			root = string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) == cfg.ClusterID
		}
	}
	if root && !force {
		return errorf(CodeBadRequest, "this device holds the network's root key: without it nobody can add or revoke admin devices; to forget it anyway, force it")
	}
	if err := os.Rename(a.Home.Dir, aside); err != nil {
		return err
	}
	logf(ctx, "the admin data of this device was set aside as %s", filepath.Base(aside))
	return nil
}
