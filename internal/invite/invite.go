// Package invite encodes and parses kvn:// invite links (docs/M2.md, 3.2).
//
// A link is "kvn://i/" followed by unpadded base64url of a binary payload,
// compact enough for a QR code:
//
//	version   1 byte (= 1)
//	root key  32 bytes (the cluster ID is derived from it)
//	enroll    16 bytes: the enrollment user's VLESS UUID
//	token     1-byte length (16..32) + bytes: the one-time invite token
//	expires   4 bytes: Unix seconds, big endian (informational; the node
//	          checks the admin-signed expiry)
//	device    1-byte length + device ID
//	nodes     1-byte count (1..8), then per node:
//	            address  1-byte length + host or IP
//	            port     2 bytes
//	            pbk      32 bytes: Reality public key
//	            sid      1-byte length (0..8) + Reality short ID bytes
//	            sni      1-byte length + server name
//	            fp       1-byte length + uTLS fingerprint (empty: "chrome")
//
// No device credentials are in the link. Parsing is strict: one canonical
// encoding per invite (Encode(Parse(s)) == s), no trailing bytes, every
// field validated.
package invite

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"kvn/internal/state"
)

// Prefix starts every invite link.
const Prefix = "kvn://i/"

// Version is the payload format version.
const Version = 1

// Limits.
const (
	MaxNodes     = 8
	MinTokenSize = 16
	MaxTokenSize = 32
	// MaxLinkLen bounds the input to Parse.
	MaxLinkLen = 2048
)

// DefaultFingerprint is used when a node has none.
const DefaultFingerprint = "chrome"

// Invite is the content of a link.
type Invite struct {
	RootKey ed25519.PublicKey
	// EnrollUUID is the enrollment user's VLESS credential.
	EnrollUUID string
	DeviceID   string
	Token      []byte
	ExpiresAt  time.Time // second precision, UTC
	Nodes      []Node
}

// Node is how to reach one node with VLESS + Reality.
type Node struct {
	Address     string
	Port        int
	PublicKey   string // Reality public key, unpadded base64url (as in records)
	ShortID     string // hex, may be empty
	SNI         string
	Fingerprint string // "" means DefaultFingerprint
}

// ClusterID is derived from the root key.
func (i *Invite) ClusterID() string { return string(state.KeyIDOf(i.RootKey)) }

var (
	b64      = base64.RawURLEncoding.Strict()
	idRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	hostRe   = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	fpRe     = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	errShort = errors.New("invite: truncated")
)

func validHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String() == s && a.Zone() == "" // canonical form only
	}
	return hostRe.MatchString(s)
}

// Validate checks the node's fields as Encode and Parse do (other link
// formats with the same node fields use it: internal/adminlink).
func (n *Node) Validate() error { return n.validate() }

func (n *Node) validate() error {
	switch {
	case !validHost(n.Address):
		return fmt.Errorf("invite: bad node address %q", n.Address)
	case n.Port < 1 || n.Port > 65535:
		return fmt.Errorf("invite: bad node port %d", n.Port)
	case !validHost(n.SNI):
		return fmt.Errorf("invite: bad sni %q", n.SNI)
	case n.Fingerprint != "" && (!fpRe.MatchString(n.Fingerprint) || n.Fingerprint == DefaultFingerprint):
		// DefaultFingerprint is always written as "" so the encoding is canonical.
		return fmt.Errorf("invite: bad fingerprint %q", n.Fingerprint)
	}
	if pk, err := b64.DecodeString(n.PublicKey); err != nil || len(pk) != 32 {
		return errors.New("invite: bad reality public key")
	}
	if sid, err := hex.DecodeString(n.ShortID); err != nil || len(sid) > 8 || hex.EncodeToString(sid) != n.ShortID {
		return fmt.Errorf("invite: bad short id %q", n.ShortID)
	}
	return nil
}

func (i *Invite) validate() error {
	switch {
	case len(i.RootKey) != ed25519.PublicKeySize:
		return errors.New("invite: bad root key")
	case !uuidRe.MatchString(i.EnrollUUID):
		return errors.New("invite: bad enrollment uuid")
	case !idRe.MatchString(i.DeviceID):
		return errors.New("invite: bad device id")
	case len(i.Token) < MinTokenSize || len(i.Token) > MaxTokenSize:
		return errors.New("invite: bad token length")
	case i.ExpiresAt.Unix() <= 0 || i.ExpiresAt.Unix() > 0xFFFFFFFF || i.ExpiresAt.Nanosecond() != 0:
		return errors.New("invite: bad expiry")
	case len(i.Nodes) == 0 || len(i.Nodes) > MaxNodes:
		return fmt.Errorf("invite: %d nodes (want 1..%d)", len(i.Nodes), MaxNodes)
	}
	for k := range i.Nodes {
		if err := i.Nodes[k].validate(); err != nil {
			return err
		}
	}
	return nil
}

// Encode renders the link.
func (i *Invite) Encode() (string, error) {
	if err := i.validate(); err != nil {
		return "", err
	}
	var b bytes.Buffer
	str := func(s string) { b.WriteByte(byte(len(s))); b.WriteString(s) }
	b.WriteByte(Version)
	b.Write(i.RootKey)
	u, _ := hex.DecodeString(strings.ReplaceAll(i.EnrollUUID, "-", ""))
	b.Write(u)
	b.WriteByte(byte(len(i.Token)))
	b.Write(i.Token)
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], uint32(i.ExpiresAt.Unix()))
	b.Write(e[:])
	str(i.DeviceID)
	b.WriteByte(byte(len(i.Nodes)))
	for _, n := range i.Nodes {
		str(n.Address)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], uint16(n.Port))
		b.Write(p[:])
		pk, _ := b64.DecodeString(n.PublicKey)
		b.Write(pk)
		sid, _ := hex.DecodeString(n.ShortID)
		b.WriteByte(byte(len(sid)))
		b.Write(sid)
		str(n.SNI)
		str(n.Fingerprint)
	}
	return Prefix + b64.EncodeToString(b.Bytes()), nil
}

type reader struct{ b []byte }

func (r *reader) n(k int) ([]byte, error) {
	if k < 0 || len(r.b) < k {
		return nil, errShort
	}
	out := r.b[:k]
	r.b = r.b[k:]
	return out, nil
}

func (r *reader) byte1() (int, error) {
	p, err := r.n(1)
	if err != nil {
		return 0, err
	}
	return int(p[0]), nil
}

func (r *reader) str() (string, error) {
	k, err := r.byte1()
	if err != nil {
		return "", err
	}
	p, err := r.n(k)
	return string(p), err
}

// Parse parses and validates a link. Surrounding whitespace is ignored.
func Parse(link string) (*Invite, error) {
	link = strings.TrimSpace(link)
	if len(link) > MaxLinkLen {
		return nil, errors.New("invite: link too long")
	}
	if !strings.HasPrefix(link, Prefix) {
		return nil, errors.New("invite: not a kvn:// invite link")
	}
	raw, err := b64.DecodeString(link[len(Prefix):])
	if err != nil {
		return nil, fmt.Errorf("invite: bad encoding: %w", err)
	}
	r := &reader{raw}
	v, err := r.byte1()
	if err != nil {
		return nil, err
	}
	if v != Version {
		return nil, fmt.Errorf("invite: unsupported version %d (update the app)", v)
	}
	inv := &Invite{}
	root, err := r.n(ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	inv.RootKey = append(ed25519.PublicKey{}, root...)
	u, err := r.n(16)
	if err != nil {
		return nil, err
	}
	h := hex.EncodeToString(u)
	inv.EnrollUUID = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	tl, err := r.byte1()
	if err != nil {
		return nil, err
	}
	tok, err := r.n(tl)
	if err != nil {
		return nil, err
	}
	inv.Token = append([]byte{}, tok...)
	e, err := r.n(4)
	if err != nil {
		return nil, err
	}
	inv.ExpiresAt = time.Unix(int64(binary.BigEndian.Uint32(e)), 0).UTC()
	if inv.DeviceID, err = r.str(); err != nil {
		return nil, err
	}
	count, err := r.byte1()
	if err != nil {
		return nil, err
	}
	if count > MaxNodes {
		return nil, fmt.Errorf("invite: %d nodes (want 1..%d)", count, MaxNodes)
	}
	for range count {
		var n Node
		if n.Address, err = r.str(); err != nil {
			return nil, err
		}
		p, err := r.n(2)
		if err != nil {
			return nil, err
		}
		n.Port = int(binary.BigEndian.Uint16(p))
		pk, err := r.n(32)
		if err != nil {
			return nil, err
		}
		n.PublicKey = b64.EncodeToString(pk)
		sl, err := r.byte1()
		if err != nil {
			return nil, err
		}
		if sl > 8 {
			return nil, errors.New("invite: short id too long")
		}
		sid, err := r.n(sl)
		if err != nil {
			return nil, err
		}
		n.ShortID = hex.EncodeToString(sid)
		if n.SNI, err = r.str(); err != nil {
			return nil, err
		}
		if n.Fingerprint, err = r.str(); err != nil {
			return nil, err
		}
		inv.Nodes = append(inv.Nodes, n)
	}
	if len(r.b) != 0 {
		return nil, errors.New("invite: trailing bytes")
	}
	if err := inv.validate(); err != nil {
		return nil, err
	}
	return inv, nil
}

// FingerprintOrDefault returns the node's fingerprint, DefaultFingerprint
// if empty.
func (n *Node) FingerprintOrDefault() string {
	if n.Fingerprint == "" {
		return DefaultFingerprint
	}
	return n.Fingerprint
}
