// Package model defines the cluster configuration entities that travel as
// JSON payloads inside admin-signed state.Record values (docs/ARCHITECTURE.md,
// section 6). The record Kind selects the payload type; the record ID is the
// entity ID.
package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"kvn/internal/state"
)

// Record kinds. state.KindAdmin is defined by the state package.
const (
	KindCluster = "cluster"
	KindNode    = "node"
	KindPolicy  = "policy"
	KindClient  = "client"
	KindDevice  = "device"
	// KindPeering holds the credentials nodes use to reach each other
	// (docs/M3.md, 3.2). Its ID is the cluster ID. It never goes into an
	// app's profile.
	KindPeering = "peering"
	// KindAdminInfo describes an admin key (docs/ADMINS.md, 4.5): its ID is
	// the key's ID (the cluster ID for the root key), its payload
	// AdminDetails. Admins take only the root key's records into account
	// (state lets any admin sign one). It is not decoded by Decode: agents
	// store and forward it as an unknown kind, and it never goes into an
	// app's profile.
	KindAdminInfo = "admin_info"
	// KindServerSSH is how admins log in to a node over SSH (docs/ADMINS.md,
	// 4.4): its ID is the node ID, its payload ServerSSH. Any admin that
	// installed or upgraded the server writes it; admins with an SSH key
	// build their server list from it. Like admin_info it is not decoded by
	// Decode and never goes into an app's profile.
	KindServerSSH = "server_ssh"
)

// ServerSSH is the payload of a server_ssh record: the SSH address of the
// node and its host key, nothing secret.
type ServerSSH struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// HostKey is the host key as an authorized_keys line (type and key).
	HostKey string `json:"host_key"`
}

// AdminDetails is the payload of an admin_info record.
type AdminDetails struct {
	// Name is the device's name (1..32 bytes, adminlink.ValidName).
	Name string `json:"name"`
	// Platform: android, macos, cli (adminlink.Platform*); may be empty.
	Platform string `json:"platform,omitempty"`
	// SSHKey is the authorized_keys line of the device's own SSH key: the
	// root key's permission for it to log in to the servers.
	SSHKey    string    `json:"ssh_key,omitempty"`
	GrantedAt time.Time `json:"granted_at"`
}

// Cluster carries cluster-wide settings. There is at most one, with
// ID equal to the cluster ID (the root key's KeyID).
type Cluster struct {
	Name string `json:"name"`
	// Enrollment is the cluster-wide enrollment user (docs/M2.md, 3.2):
	// its credentials go into every invite link and can reach only the
	// enrollment part of the nodes' client API. Nil: no invites yet.
	Enrollment *Enrollment `json:"enrollment,omitempty"`
}

// Enrollment holds the enrollment user's VLESS credential. Replacing it
// (a new cluster record) invalidates links not yet used, not enrolled
// devices.
type Enrollment struct {
	VLESSUUID string `json:"vless_uuid"`
}

// EnrollmentUserID is the xray user (email) of the enrollment user on
// every node. It is reserved: no device may have this ID.
const EnrollmentUserID = "kvn.enroll"

// Peering is the payload of the peering record: the VLESS credential of
// the node-to-node user (PeerUserID). Every node accepts it on its VPN
// inbound and routes it only to its peer listener; every node dials its
// neighbours with it.
type Peering struct {
	VLESSUUID string `json:"vless_uuid"`
}

// PeerUserID is the xray user (email) of the node-to-node user on every
// node. It is reserved: no device may have this ID, and its traffic is not
// accounted.
const PeerUserID = "kvn.peer"

// Node statuses.
const (
	NodeActive   = "active"
	NodeExcluded = "excluded" // stays in the cluster, not handed to clients
	NodeRetiring = "retiring" // handed to clients as the last candidate
)

// ParseNodeStatus accepts a node status as an admin types it: the record
// values and their aliases "disabled" (excluded) and "draining"
// (retiring). Records only ever hold the three values above: an agent
// rejects any other (Node.Validate), so new spellings stay on the admin
// side (docs/M3.md, 3.5).
func ParseNodeStatus(s string) (string, bool) {
	switch s {
	case NodeActive:
		return NodeActive, true
	case NodeExcluded, "disabled":
		return NodeExcluded, true
	case NodeRetiring, "draining":
		return NodeRetiring, true
	}
	return "", false
}

// Node is one VPS. The record signed by an admin doubles as the node
// certificate: it binds the node's own Ed25519 key (NodeKey) to its ID.
// The record ID is state.KeyIDOf(NodeKey).
type Node struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host or IP clients connect to
	NodeKey []byte `json:"node_key"`
	Status  string `json:"status"`
	VLESS   *VLESS `json:"vless,omitempty"`
}

// NodeTombstone is the payload of a node's deletion (server remove,
// docs/M3.md 7.3): its name and node key, so that its reports and
// enrollment observations stay verifiable after its record is gone (its
// traffic this month still counts, enrollments made through it stay in
// force). A node removed as compromised has no key in its tombstone:
// everything it signed is dropped on every node and no longer accepted.
// Tombstones without a payload (before M3.5) are neither: what a node
// already holds of such a node stays, dormant, and nothing new is taken.
type NodeTombstone struct {
	Name        string `json:"name,omitempty"`
	NodeKey     []byte `json:"node_key,omitempty"`
	Compromised bool   `json:"compromised,omitempty"`
}

// VLESS holds the public VLESS+Reality parameters of a node. The Reality
// private key never leaves the node.
type VLESS struct {
	Port      int      `json:"port"`
	SNI       string   `json:"sni"`
	Dest      string   `json:"dest"` // host:port Reality forwards unauthenticated traffic to
	PublicKey string   `json:"public_key"`
	ShortIDs  []string `json:"short_ids"`
	// Fingerprint is the uTLS fingerprint suggested to clients.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Policy limits a client. Zero values mean "no limit".
type Policy struct {
	Name string `json:"name"`
	// QuotaBytes caps up+down traffic of all the client's devices on all
	// nodes within one period.
	QuotaBytes uint64 `json:"quota_bytes,omitempty"`
	// Period is the quota reset period. Only PeriodMonth is supported.
	Period    string     `json:"period,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// MaxDevices is the number of registered devices, not concurrent sessions.
	MaxDevices int `json:"max_devices,omitempty"`
	// SpeedLimitKbps is stored but not enforced in M1.
	SpeedLimitKbps int `json:"speed_limit_kbps,omitempty"`
}

const PeriodMonth = "month"

// Client statuses.
const (
	ClientActive  = "active"
	ClientPaused  = "paused"
	ClientRevoked = "revoked"
)

type Client struct {
	Name     string `json:"name"`
	PolicyID string `json:"policy_id,omitempty"`
	Status   string `json:"status"`
}

// Device types.
const (
	DeviceApp    = "app"
	DeviceRouter = "router"
	DeviceThird  = "third-party"
)

// Device is one set of credentials of a client. A device is revoked by
// deleting its record (tombstone).
type Device struct {
	ClientID string `json:"client_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	// PublicKey is the device's own key, used by app registration (M2).
	PublicKey []byte `json:"public_key,omitempty"`
	// CreatedAt orders a client's devices for the device limit.
	CreatedAt time.Time `json:"created_at"`
	// VLESSUUID is the device's VLESS credential, the same on every node.
	VLESSUUID string `json:"vless_uuid"`
	// Invite, if set, lets an app enroll as this device once with the
	// invite token (docs/M2.md, 3.3). Devices without it (static vless://
	// links, routers) work as before.
	Invite *Invite `json:"invite,omitempty"`
}

// DeviceTombstone is the payload of a device's deletion (revocation): the
// client it belonged to, so its traffic this period still counts for the
// client (quota, totals). Tombstones without it (before M2) count for
// nobody.
type DeviceTombstone struct {
	ClientID string `json:"client_id"`
}

// Invite is the admin-signed part of an invitation: the SHA-256 of the
// one-time token (the token itself is only in the link) and its expiry.
// Who used it is the node's observation, not part of the record.
type Invite struct {
	TokenHash []byte    `json:"token_hash"`
	ExpiresAt time.Time `json:"expires_at"`
}

// InviteTokenSize is the length of an invite token: 128 random bits.
const InviteTokenSize = 16

// NewInviteToken returns a fresh random invite token and its hash.
func NewInviteToken() (token, hash []byte) {
	token = make([]byte, InviteTokenSize)
	if _, err := rand.Read(token); err != nil {
		panic(err)
	}
	return token, InviteTokenHash(token)
}

// InviteTokenHash is what a device record stores for a token.
func InviteTokenHash(token []byte) []byte {
	sum := sha256.Sum256(token)
	return sum[:]
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	shortIDRe = regexp.MustCompile(`^([0-9a-f]{2}){0,8}$`)
	idRe      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// ValidID reports whether s is acceptable as an entity ID. IDs end up in
// xray user emails and stats names, so they are restricted to a safe alphabet.
func ValidID(s string) bool { return idRe.MatchString(s) }

func (n *Node) Validate(id string) error {
	if len(n.NodeKey) != 32 || string(state.KeyIDOf(n.NodeKey)) != id {
		return errors.New("node: node_key does not match record id")
	}
	if n.Address == "" {
		return errors.New("node: empty address")
	}
	switch n.Status {
	case NodeActive, NodeExcluded, NodeRetiring:
	default:
		return fmt.Errorf("node: bad status %q", n.Status)
	}
	if v := n.VLESS; v != nil {
		if v.Port < 1 || v.Port > 65535 {
			return fmt.Errorf("node: bad vless port %d", v.Port)
		}
		if v.SNI == "" || v.Dest == "" || v.PublicKey == "" || len(v.ShortIDs) == 0 {
			return errors.New("node: incomplete vless settings")
		}
		for _, s := range v.ShortIDs {
			if !shortIDRe.MatchString(s) {
				return fmt.Errorf("node: bad short id %q", s)
			}
		}
	}
	return nil
}

func (p *Policy) Validate() error {
	if p.Period != "" && p.Period != PeriodMonth {
		return fmt.Errorf("policy: unsupported period %q", p.Period)
	}
	if p.MaxDevices < 0 {
		return errors.New("policy: negative max_devices")
	}
	return nil
}

func (c *Client) Validate() error {
	switch c.Status {
	case ClientActive, ClientPaused, ClientRevoked:
	default:
		return fmt.Errorf("client: bad status %q", c.Status)
	}
	if c.PolicyID != "" && !ValidID(c.PolicyID) {
		return errors.New("client: bad policy id")
	}
	return nil
}

func (d *Device) Validate() error {
	if !ValidID(d.ClientID) {
		return errors.New("device: bad client id")
	}
	if !uuidRe.MatchString(d.VLESSUUID) {
		return errors.New("device: bad vless uuid")
	}
	if inv := d.Invite; inv != nil {
		if len(inv.TokenHash) != sha256.Size {
			return errors.New("device: bad invite token hash")
		}
		if inv.ExpiresAt.IsZero() {
			return errors.New("device: invite without expiry")
		}
	}
	return nil
}

func (p *Peering) Validate() error {
	if !uuidRe.MatchString(p.VLESSUUID) {
		return errors.New("peering: bad vless uuid")
	}
	return nil
}

func (c *Cluster) Validate() error {
	if e := c.Enrollment; e != nil && !uuidRe.MatchString(e.VLESSUUID) {
		return errors.New("cluster: bad enrollment vless uuid")
	}
	return nil
}

// Decode unmarshals and validates the payload of a live record. It returns
// one of *Cluster, *Node, *Policy, *Client, *Device, *Peering, *Routing; for
// unknown kinds (including state.KindAdmin) it returns nil, nil.
func Decode(rec state.Record) (any, error) {
	if !ValidID(rec.ID) {
		return nil, fmt.Errorf("%s: bad id %q", rec.Kind, rec.ID)
	}
	if rec.Deleted {
		return nil, nil
	}
	if rec.Kind == KindDevice && (rec.ID == EnrollmentUserID || rec.ID == PeerUserID) {
		return nil, fmt.Errorf("%s: id %q is reserved for a service user", rec.Kind, rec.ID)
	}
	var v interface{ validate(id string) error }
	switch rec.Kind {
	case KindCluster:
		v = &clusterV{}
	case KindNode:
		v = &nodeV{}
	case KindPolicy:
		v = &policyV{}
	case KindClient:
		v = &clientV{}
	case KindDevice:
		v = &deviceV{}
	case KindPeering:
		v = &peeringV{}
	case KindRouting:
		if len(rec.Payload) > MaxRoutingBytes {
			return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, &RoutingLimitError{What: "bytes", N: len(rec.Payload), Max: MaxRoutingBytes})
		}
		v = &routingV{}
	default:
		return nil, nil
	}
	if err := json.Unmarshal(rec.Payload, v); err != nil {
		return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, err)
	}
	if err := v.validate(rec.ID); err != nil {
		return nil, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, err)
	}
	switch x := v.(type) {
	case *clusterV:
		return &x.Cluster, nil
	case *nodeV:
		return &x.Node, nil
	case *policyV:
		return &x.Policy, nil
	case *clientV:
		return &x.Client, nil
	case *deviceV:
		return &x.Device, nil
	case *peeringV:
		return &x.Peering, nil
	case *routingV:
		return &x.Routing, nil
	}
	panic("unreachable")
}

type clusterV struct{ Cluster }
type nodeV struct{ Node }
type policyV struct{ Policy }
type clientV struct{ Client }
type deviceV struct{ Device }
type peeringV struct{ Peering }
type routingV struct{ Routing }

func (x *clusterV) validate(string) error { return x.Cluster.Validate() }
func (x *nodeV) validate(id string) error { return x.Node.Validate(id) }
func (x *policyV) validate(string) error  { return x.Policy.Validate() }
func (x *clientV) validate(string) error  { return x.Client.Validate() }
func (x *deviceV) validate(string) error  { return x.Device.Validate() }
func (x *peeringV) validate(string) error { return x.Peering.Validate() }
func (x *routingV) validate(string) error { return x.Routing.Validate() }

// Period returns the usage period key ("YYYY-MM", UTC) for t.
func Period(t time.Time) string { return t.UTC().Format("2006-01") }

// NewID returns a random entity ID with the given prefix, e.g. "c-1a2b3c4d5e6f".
func NewID(prefix string) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}

// NewUUID returns a random RFC 4122 version 4 UUID.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// NewShortID returns a random 8-byte Reality short ID in hex.
func NewShortID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
