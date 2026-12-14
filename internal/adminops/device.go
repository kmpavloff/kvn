package adminops

import (
	"context"
	"fmt"
	"time"

	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/policy"
	"kvn/internal/state"
	"kvn/internal/vless"
)

// DefaultInviteTTL is how long an invite link stays usable.
const DefaultInviteTTL = 72 * time.Hour

// DeviceAddRequest adds a device to a client.
type DeviceAddRequest struct {
	Client string
	// Name (default: <client>-<n>).
	Name string
	// Type: app, router, third-party (default: app with Invite, else
	// third-party).
	Type string
	// Invite makes a one-time kvn:// link for the kvn app instead of
	// static vless:// links; InviteTTL is its lifetime (default
	// DefaultInviteTTL).
	Invite    bool
	InviteTTL time.Duration
}

// Link is a static vless:// link of a device for one server.
type Link struct {
	Server string `json:"server"`
	NodeID string `json:"node_id"`
	URL    string `json:"url"`
}

// InviteInfo is a device's invite link. The token in it exists only
// here: the records hold its hash.
type InviteInfo struct {
	DeviceID  string    `json:"device_id"`
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
	// Replaced: the device had an earlier invite, which no longer works.
	Replaced bool `json:"replaced,omitempty"`
}

// DeviceAddResult is a new device with its links or invite.
type DeviceAddResult struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	ClientID string `json:"client_id"`
	Client   string `json:"client"`
	Type     string `json:"type"`
	// Links: static links (no invite); empty while no server has VLESS.
	Links []Link `json:"links"`
	// Invite is set for an invite.
	Invite *InviteInfo `json:"invite,omitempty"`
}

// DeviceAdd adds a device; it returns its static links or, with Invite,
// the invite link.
func (a *Admin) DeviceAdd(ctx context.Context, req DeviceAddRequest) (*DeviceAddResult, error) {
	if req.Type == "" {
		req.Type = model.DeviceThird
		if req.Invite {
			req.Type = model.DeviceApp
		}
	}
	if req.InviteTTL == 0 {
		req.InviteTTL = DefaultInviteTTL
	}
	if req.InviteTTL < 0 {
		return nil, errorf(CodeBadRequest, "--invite-ttl must be positive")
	}
	switch req.Type {
	case model.DeviceApp, model.DeviceRouter, model.DeviceThird:
	default:
		return nil, errorf(CodeBadRequest, "bad --type %s", req.Type)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	v := c.view()
	cid, client, err := findClient(v, req.Client)
	if err != nil {
		return nil, err
	}
	if client.Status == model.ClientRevoked {
		return nil, errorf(CodeClientRevoked, "client is revoked")
	}
	if !policy.CanAddDevice(v, cid) {
		return nil, errorf(CodeDeviceLimit, "client has reached its device limit (or its policy is missing)")
	}
	if req.Name == "" {
		req.Name = fmt.Sprintf("%s-%d", client.Name, len(v.ClientDevices(cid))+1)
	}
	did := model.NewID("d")
	dev := model.Device{
		ClientID:  cid,
		Name:      req.Name,
		Type:      req.Type,
		CreatedAt: time.Now().UTC(),
		VLESSUUID: model.NewUUID(),
	}
	var recs []state.Record
	var token []byte
	if req.Invite {
		if len(inviteNodes(v)) == 0 {
			return nil, errorf(CodeNoServers, "no servers with VLESS yet: add one with \"kvn server add\" first")
		}
		if recs, err = a.ensureEnrollment(c); err != nil {
			return nil, err
		}
		var hash []byte
		token, hash = model.NewInviteToken()
		dev.Invite = &model.Invite{TokenHash: hash, ExpiresAt: time.Now().Add(req.InviteTTL).Truncate(time.Second).UTC()}
	}
	rec, err := c.sign(model.KindDevice, did, dev, false)
	if err != nil {
		return nil, err
	}
	if err := c.commit(ctx, append(recs, rec)...); err != nil {
		return nil, err
	}
	res := &DeviceAddResult{DeviceID: did, Name: req.Name, ClientID: cid, Client: client.Name, Type: req.Type, Links: []Link{}}
	if req.Invite {
		if res.Invite, err = a.inviteLink(c, did, token); err != nil {
			return nil, err
		}
		return res, nil
	}
	if res.Links, err = deviceLinks(c.view(), did); err != nil {
		return nil, err
	}
	return res, nil
}

// ensureEnrollment returns a new cluster settings record with an
// enrollment user if the cluster has none yet (signed and applied
// locally), or nothing.
func (a *Admin) ensureEnrollment(c *cluster) ([]state.Record, error) {
	v := c.view()
	if v.Cluster != nil && v.Cluster.Enrollment != nil {
		return nil, nil
	}
	cl := model.Cluster{}
	if v.Cluster != nil {
		cl = *v.Cluster
	}
	if cl.Name == "" {
		cfg, err := a.Home.Config()
		if err != nil {
			return nil, err
		}
		cl.Name = cfg.ClusterName
	}
	cl.Enrollment = &model.Enrollment{VLESSUUID: model.NewUUID()}
	rec, err := c.sign(model.KindCluster, c.rep.ClusterID(), cl, false)
	if err != nil {
		return nil, err
	}
	return []state.Record{rec}, nil
}

// inviteNodes are the nodes an invite lists: active ones with VLESS, at
// most invite.MaxNodes.
func inviteNodes(v *model.View) []invite.Node {
	var out []invite.Node
	for _, nid := range sortedKeys(v.Nodes) {
		n := v.Nodes[nid]
		if n.VLESS == nil || n.Status != model.NodeActive || len(out) == invite.MaxNodes {
			continue
		}
		fp := n.VLESS.Fingerprint
		if fp == invite.DefaultFingerprint {
			fp = ""
		}
		out = append(out, invite.Node{Address: n.Address, Port: n.VLESS.Port, PublicKey: n.VLESS.PublicKey,
			ShortID: n.VLESS.ShortIDs[0], SNI: n.VLESS.SNI, Fingerprint: fp})
	}
	return out
}

// inviteLink makes the kvn:// link of a device's current invite.
func (a *Admin) inviteLink(c *cluster, deviceID string, token []byte) (*InviteInfo, error) {
	v := c.view()
	dev := v.Devices[deviceID]
	root, err := a.Home.RootKey()
	if err != nil {
		return nil, err
	}
	inv := &invite.Invite{RootKey: root, EnrollUUID: v.Cluster.Enrollment.VLESSUUID, DeviceID: deviceID,
		Token: token, ExpiresAt: dev.Invite.ExpiresAt, Nodes: inviteNodes(v)}
	link, err := inv.Encode()
	if err != nil {
		return nil, err
	}
	return &InviteInfo{DeviceID: deviceID, Link: link, ExpiresAt: dev.Invite.ExpiresAt}, nil
}

// DeviceInvite gives a device that has not enrolled yet a new invite (the
// previous link stops working). Every server must be reachable: enrollment
// is a node's observation.
func (a *Admin) DeviceInvite(ctx context.Context, ref string, ttl time.Duration) (*InviteInfo, error) {
	if ttl == 0 {
		ttl = DefaultInviteTTL
	}
	if ttl < 0 {
		return nil, errorf(CodeBadRequest, "--ttl must be positive")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	v := c.view()
	did, dev, err := findDevice(v, ref)
	if err != nil {
		return nil, err
	}
	if len(inviteNodes(v)) == 0 {
		return nil, errorf(CodeNoServers, "no servers with VLESS yet: add one with \"kvn server add\" first")
	}
	if len(c.sessions) < len(c.servers) {
		return nil, errorf(CodeServerUnreachable, "not every server is reachable; cannot tell whether the device has enrolled")
	}
	if at, ok := c.enrollments(ctx)[did]; ok {
		return nil, errorf(CodeDeviceEnrolled, "device %s enrolled on %s; an enrolled device gets no new invite (revoke it and add a new one)",
			did, at.Local().Format("2006-01-02 15:04"))
	}
	recs, err := a.ensureEnrollment(c)
	if err != nil {
		return nil, err
	}
	token, hash := model.NewInviteToken()
	nd := *dev
	nd.Invite = &model.Invite{TokenHash: hash, ExpiresAt: time.Now().Add(ttl).Truncate(time.Second).UTC()}
	if nd.Type == model.DeviceThird {
		nd.Type = model.DeviceApp
	}
	rec, err := c.sign(model.KindDevice, did, nd, false)
	if err != nil {
		return nil, err
	}
	if err := c.commit(ctx, append(recs, rec)...); err != nil {
		return nil, err
	}
	if dev.Invite != nil {
		c.logf("the previous invite of %s no longer works", did)
	}
	inv, err := a.inviteLink(c, did, token)
	if err != nil {
		return nil, err
	}
	inv.Replaced = dev.Invite != nil
	return inv, nil
}

// enrollments collects, from every connected server, when each device
// enrolled (the earliest if several report it).
func (c *cluster) enrollments(ctx context.Context) map[string]time.Time {
	out := map[string]time.Time{}
	for _, s := range c.sessions {
		st, err := s.API.Status(ctx)
		if err != nil {
			c.logf("warning: %s: status: %v", s.Server.Name, err)
			continue
		}
		for id, d := range st.Devices {
			if d.EnrolledAt != nil {
				if cur, ok := out[id]; !ok || d.EnrolledAt.Before(cur) {
					out[id] = *d.EnrolledAt
				}
			}
		}
	}
	return out
}

// deviceLinks returns one vless:// link per active node with VLESS.
func deviceLinks(v *model.View, deviceID string) ([]Link, error) {
	dev := v.Devices[deviceID]
	out := []Link{}
	for _, nid := range sortedKeys(v.Nodes) {
		node := v.Nodes[nid]
		if node.VLESS == nil || node.Status == model.NodeExcluded {
			continue
		}
		l, err := vless.NewLink(node, dev, dev.Name+"@"+node.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, Link{Server: node.Name, NodeID: nid, URL: l.String()})
	}
	return out, nil
}

// DeviceLinks returns a device's static vless:// links (for routers and
// third-party clients). They carry the device credential.
func (a *Admin) DeviceLinks(ctx context.Context, ref string) (string, []Link, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return "", nil, err
	}
	defer c.Close()
	v := c.view()
	did, _, err := findDevice(v, ref)
	if err != nil {
		return "", nil, err
	}
	links, err := deviceLinks(v, did)
	return did, links, err
}

// DeviceRevoke revokes a device (a tombstone of its record).
func (a *Admin) DeviceRevoke(ctx context.Context, ref string) (string, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	did, dev, err := findDevice(c.view(), ref)
	if err != nil {
		return "", "", err
	}
	rec, err := c.sign(model.KindDevice, did, nil, true)
	if err != nil {
		return "", "", err
	}
	if err := c.commit(ctx, rec); err != nil {
		return "", "", err
	}
	return did, dev.Name, nil
}

// DeviceInfo is a device with its access decision and app enrollment.
type DeviceInfo struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	ClientID   string    `json:"client_id"`
	ClientName string    `json:"client_name,omitempty"`
	Type       string    `json:"type"`
	CreatedAt  time.Time `json:"created_at"`
	// EnrolledAt: when the kvn app enrolled with the invite (earliest a
	// reachable server saw it).
	EnrolledAt *time.Time `json:"enrolled_at,omitempty"`
	// InviteExpiresAt: the device's invite (not yet enrolled devices).
	InviteExpiresAt *time.Time `json:"invite_expires_at,omitempty"`
	// Allowed, BlockReason: the access decision from the policy.
	Allowed     bool   `json:"allowed"`
	BlockReason string `json:"block_reason,omitempty"`
}

// DeviceList lists devices, of one client if clientRef is set.
func (a *Admin) DeviceList(ctx context.Context, clientRef string) ([]DeviceInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	v := c.view()
	filter := ""
	if clientRef != "" {
		if filter, _, err = findClient(v, clientRef); err != nil {
			return nil, err
		}
	}
	decisions := policy.Evaluate(v, c.usage(ctx), time.Now())
	enrolled := c.enrollments(ctx)
	out := []DeviceInfo{}
	for _, id := range sortedKeys(v.Devices) {
		d := v.Devices[id]
		if filter != "" && d.ClientID != filter {
			continue
		}
		di := DeviceInfo{ID: id, Name: d.Name, ClientID: d.ClientID, Type: d.Type, CreatedAt: d.CreatedAt, Allowed: true}
		if dec := decisions[id]; !dec.Allowed {
			di.Allowed, di.BlockReason = false, dec.Reason
		}
		if cl, ok := v.Clients[d.ClientID]; ok {
			di.ClientName = cl.Name
		}
		if at, ok := enrolled[id]; ok {
			di.EnrolledAt = &at
		}
		if d.Invite != nil {
			t := d.Invite.ExpiresAt
			di.InviteExpiresAt = &t
		}
		out = append(out, di)
	}
	return out, nil
}
