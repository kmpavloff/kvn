package adminops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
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
	// Reset: the device got a new VLESS credential with this invite
	// (DeviceInviteRequest.Reset); ReplacedEnrolledAt is when the app
	// installation that lost access had enrolled, if one had.
	Reset              bool       `json:"reset,omitempty"`
	ReplacedEnrolledAt *time.Time `json:"replaced_enrolled_at,omitempty"`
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

// InviteMaxNodes bounds the nodes an invite lists (docs/M3.md, 5.1): the
// app needs one that answers to enroll and gets the others with the
// profile; three keep the QR code small (version 13 at level L). The
// link format allows invite.MaxNodes.
const InviteMaxNodes = 3

// inviteNodes are the nodes an invite lists: active ones with VLESS, in
// node ID order, at most InviteMaxNodes.
func inviteNodes(v *model.View) []invite.Node {
	var out []invite.Node
	for _, nid := range sortedKeys(v.Nodes) {
		n := v.Nodes[nid]
		if n.VLESS == nil || n.Status != model.NodeActive || len(out) == InviteMaxNodes {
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

// DeviceInviteRequest asks for a new invite for a device.
type DeviceInviteRequest struct {
	Device string
	// TTL is the invite's lifetime (default DefaultInviteTTL).
	TTL time.Duration
	// Reset allows a device whose app has already enrolled (reinstall,
	// new phone): the device keeps its ID, name, client, policy and
	// usage but gets a new VLESS credential, so the installation that
	// enrolled (and any static link) stops working at once; the app that
	// accepts the new invite takes over the device (docs/M2.md, 3.3).
	Reset bool
}

// DeviceInvite gives a device a new invite (the previous link stops
// working). A device whose app has enrolled gets one only with Reset.
// The admin must be able to tell whether the device has enrolled: every
// server answers, or a server that does not is covered by a reachable one
// that exchanged enrollments with it lately (docs/M3.md, 3.6). With Reset
// every agent must be able to move the device to a new installation (from
// its info, or from its latest report if it is not reachable).
func (a *Admin) DeviceInvite(ctx context.Context, req DeviceInviteRequest) (*InviteInfo, error) {
	ttl := req.TTL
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
	did, dev, err := findDevice(v, req.Device)
	if err != nil {
		return nil, err
	}
	if len(inviteNodes(v)) == 0 {
		return nil, errorf(CodeNoServers, "no servers with VLESS yet: add one with \"kvn server add\" first")
	}
	unreached, err := c.enrollmentCoverage(ctx, v)
	if err != nil {
		return nil, err
	}
	at, enrolled := c.enrollments(ctx)[did]
	if enrolled && !req.Reset {
		return nil, errorf(CodeDeviceEnrolled, "device %s enrolled on %s; to move it to a new app installation, reset it (\"kvn device invite %s --reset\"): the installation that enrolled stops working",
			did, at.Local().Format("2006-01-02 15:04"), did)
	}
	if req.Reset {
		for _, s := range c.sessions {
			info, err := s.API.Info(ctx)
			if err != nil {
				return nil, errorf(CodeServerUnreachable, "%s: info: %v", s.Server.Name, err)
			}
			if !info.Has(agentapi.FeatureReenroll) {
				return nil, errorf(CodeAgentTooOld, "the agent on %s cannot move an enrolled device to a new installation; update it first (run \"kvn server add\" for it again)", s.Server.Name)
			}
		}
		for name, p := range unreached {
			if !slices.Contains(p.Features, agentapi.FeatureReenroll) {
				return nil, errorf(CodeAgentTooOld, "the agent on %s cannot move an enrolled device to a new installation; update it first (run \"kvn server add\" for it again)", name)
			}
		}
	}
	recs, err := a.ensureEnrollment(c)
	if err != nil {
		return nil, err
	}
	token, hash := model.NewInviteToken()
	nd := *dev
	nd.Invite = &model.Invite{TokenHash: hash, ExpiresAt: time.Now().Add(ttl).Truncate(time.Second).UTC()}
	if req.Reset {
		nd.VLESSUUID = model.NewUUID()
	}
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
	switch {
	case req.Reset && enrolled:
		c.logf("device %s was reset: the app installation that enrolled on %s no longer has access; the one that accepts this invite takes over (traffic and limits stay)",
			did, at.Local().Format("2006-01-02 15:04"))
	case req.Reset:
		c.logf("device %s was reset: its previous credentials no longer work", did)
	case dev.Invite != nil:
		c.logf("the previous invite of %s no longer works", did)
	}
	inv, err := a.inviteLink(c, did, token)
	if err != nil {
		return nil, err
	}
	inv.Replaced = dev.Invite != nil
	inv.Reset = req.Reset
	if req.Reset && enrolled {
		inv.ReplacedEnrolledAt = &at
	}
	return inv, nil
}

// enrollSyncWindow: a server the admin cannot reach still counts as known
// for "device invite" if a reachable server exchanged with it at most this
// long ago (docs/M3.md, 3.6).
const enrollSyncWindow = 5 * time.Minute

// enrollmentCoverage checks that the admin can tell whether a device has
// enrolled (docs/M3.md, 3.6). Every server must answer, or be covered: a
// reachable server that replicates enrollments (feature enroll_obs) ended
// a round with it at most enrollSyncWindow ago (by its own clock), and the
// unreached server's latest report, verified with its node key, shows it
// replicates enrollments too (so its enrollments are in the reachable
// server's status). It returns the latest report of each covered server,
// by name.
func (c *cluster) enrollmentCoverage(ctx context.Context, v *model.View) (map[string]agentapi.ReportPayload, error) {
	reached := map[string]bool{}
	for _, s := range c.sessions {
		reached[s.Server.Name] = true
	}
	var missing []admin.Server
	for _, srv := range c.servers {
		if !reached[srv.Name] {
			missing = append(missing, srv)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	if len(c.sessions) == 0 {
		return nil, errorf(CodeServerUnreachable, "no server is reachable; cannot tell whether the device has enrolled")
	}
	// When each reachable server replicating enrollments last synced with
	// each neighbour, and who.
	type seen struct {
		age time.Duration
		via string
	}
	synced := map[string]seen{}
	for _, s := range c.sessions {
		info, err := s.API.Info(ctx)
		if err != nil || !info.Has(agentapi.FeatureEnrollObs) {
			continue
		}
		h, err := s.API.Health(ctx)
		if err != nil {
			continue
		}
		for _, p := range h.Peers {
			if p.LastSync.IsZero() {
				continue
			}
			age := h.Time.Sub(p.LastSync)
			if cur, ok := synced[p.NodeID]; !ok || age < cur.age {
				synced[p.NodeID] = seen{age, s.Server.Name}
			}
		}
	}
	reports := latestReports(ctx, v, c.sessions)
	out := map[string]agentapi.ReportPayload{}
	var why []string
	for _, srv := range missing {
		sy, ok := synced[srv.NodeID]
		if !ok || sy.age > enrollSyncWindow {
			why = append(why, fmt.Sprintf("%s is not reachable and no reachable server has exchanged enrollments with it in the last %d minutes",
				srv.Name, int(enrollSyncWindow/time.Minute)))
			continue
		}
		var p agentapi.ReportPayload
		if r, ok := reports[srv.NodeID]; !ok || json.Unmarshal(r.r.Payload, &p) != nil || !slices.Contains(p.Features, agentapi.FeatureEnrollObs) {
			why = append(why, fmt.Sprintf("%s is not reachable and its agent does not replicate enrollments (update it)", srv.Name))
			continue
		}
		out[srv.Name] = p
		c.logf("%s: not reachable; its enrollments are known from %s (exchanged %s ago)", srv.Name, sy.via, max(sy.age, 0).Round(time.Second))
	}
	if len(why) > 0 {
		return nil, errorf(CodeServerUnreachable, "%s; cannot tell whether the device has enrolled", strings.Join(why, "; "))
	}
	return out, nil
}

// enrollments collects, from every connected server, when each device
// enrolled (the earliest if several report it; with agents of M3.3 every
// one reports the enrollments of every node it exchanges with). conflicts
// are the devices whose invite some server saw used twice.
func (c *cluster) enrollmentsAndConflicts(ctx context.Context) (map[string]time.Time, map[string]bool) {
	out, conflicts := map[string]time.Time{}, map[string]bool{}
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
			if d.EnrollConflict {
				conflicts[id] = true
			}
		}
	}
	return out, conflicts
}

func (c *cluster) enrollments(ctx context.Context) map[string]time.Time {
	out, _ := c.enrollmentsAndConflicts(ctx)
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
	// The tombstone names the client, so the device's traffic this period
	// still counts for it.
	rec, err := c.sign(model.KindDevice, did, model.DeviceTombstone{ClientID: dev.ClientID}, true)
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
	// EnrollConflict: the invite was used by two app installations (on
	// servers that had not heard of each other yet; a sign of a leaked
	// link): one of them has lost access. A reset ("device invite
	// --reset") clears it.
	EnrollConflict bool `json:"enroll_conflict,omitempty"`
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
	enrolled, conflicts := c.enrollmentsAndConflicts(ctx)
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
		di.EnrollConflict = conflicts[id]
		if d.Invite != nil {
			t := d.Invite.ExpiresAt
			di.InviteExpiresAt = &t
		}
		out = append(out, di)
	}
	return out, nil
}
