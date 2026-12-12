// Package model defines the cluster configuration entities that travel as
// JSON payloads inside admin-signed state.Record values (docs/ARCHITECTURE.md,
// section 6). The record Kind selects the payload type; the record ID is the
// entity ID.
package model

import (
	"crypto/rand"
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
)

// Cluster carries cluster-wide settings. There is at most one, with
// ID equal to the cluster ID (the root key's KeyID).
type Cluster struct {
	Name string `json:"name"`
	// RootRecoveryDisabled turns off adding admin keys through root access
	// to a node (docs/ARCHITECTURE.md, 5.5). The default is enabled.
	RootRecoveryDisabled bool `json:"root_recovery_disabled,omitempty"`
	// RecoveredAdmins lists admin keys (KeyIDs) added through root recovery
	// that stay valid while it is disabled. Admins added that way are
	// verified against the current setting by every replica, also one that
	// receives them later, so disabling recovery without listing them
	// would drop them on new replicas.
	RecoveredAdmins []string `json:"recovered_admins,omitempty"`
}

// Node statuses.
const (
	NodeActive   = "active"
	NodeExcluded = "excluded" // stays in the cluster, not handed to clients
	NodeRetiring = "retiring"
)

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
	return nil
}

// Decode unmarshals and validates the payload of a live record. It returns
// one of *Cluster, *Node, *Policy, *Client, *Device; for unknown kinds
// (including state.KindAdmin) it returns nil, nil.
func Decode(rec state.Record) (any, error) {
	if !ValidID(rec.ID) {
		return nil, fmt.Errorf("%s: bad id %q", rec.Kind, rec.ID)
	}
	if rec.Deleted {
		return nil, nil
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
	}
	panic("unreachable")
}

type clusterV struct{ Cluster }
type nodeV struct{ Node }
type policyV struct{ Policy }
type clientV struct{ Client }
type deviceV struct{ Device }

func (*clusterV) validate(string) error   { return nil }
func (x *nodeV) validate(id string) error { return x.Node.Validate(id) }
func (x *policyV) validate(string) error  { return x.Policy.Validate() }
func (x *clientV) validate(string) error  { return x.Client.Validate() }
func (x *deviceV) validate(string) error  { return x.Device.Validate() }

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
