// Package adminlink encodes and parses the two links that give a second
// device admin access (docs/ADMINS.md, 3.2): the admin invite "kvn://a/..."
// that the main device (the root key) shows, and the request
// "kvn://r/..." that the new device answers with.
//
// Both are "kvn://a/" or "kvn://r/" followed by unpadded base64url of a
// binary payload, compact enough for a QR code. The admin invite:
//
//	version   1 byte (= 1)
//	root key  32 bytes (the cluster ID is derived from it)
//	pairing   4 bytes: the pairing ID
//	secret    16 bytes: the pairing secret (the key of the request's
//	          authenticity code)
//	expires   4 bytes: Unix seconds, big endian
//	rights    1 byte: bit 0 = server login (SSH) offered; others zero
//	cluster   1-byte length (0..32) + the cluster name, UTF-8
//	name      1-byte length (0..32) + a suggested device name, UTF-8
//	peer      16 bytes: the VLESS UUID of the node-to-node user (kvn.peer),
//	          the pass to the nodes' admin listener inside VLESS
//	nodes     1-byte count (1..3), then per node:
//	            id       8 bytes: the node ID (the addressee of signed
//	                     admin requests)
//	            address, port, pbk, sid, sni, fp as in kvn://i/ (package
//	                     invite)
//
// The request:
//
//	version   1 byte (= 1)
//	cluster   8 bytes: the cluster ID of the invite
//	pairing   4 bytes: the pairing ID of the invite
//	admin key 32 bytes: the new device's Ed25519 admin public key
//	ssh       1 byte (0 or 1), then, if 1, 32 bytes: the new device's
//	          Ed25519 SSH public key
//	platform  1 byte: 1 android, 2 macos, 3 cli
//	name      1-byte length (1..32) + the device name, UTF-8
//	mac       16 bytes: HMAC-SHA256 with the pairing secret over
//	          "kvn-admin-request-v1" and every byte above, truncated
//
// Parsing is strict, as in package invite: one canonical encoding per link
// (Encode(Parse(s)) == s), no trailing bytes, every field validated.
//
// The invite holds the pairing secret: with it anyone can make a request
// the main device accepts by its code (it still shows the fingerprint and
// asks). Links are never logged.
package adminlink

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kvn/internal/invite"
	"kvn/internal/state"
)

// Link prefixes.
const (
	InvitePrefix  = "kvn://a/"
	RequestPrefix = "kvn://r/"
)

// Version is the payload format version of both links.
const Version = 1

// Limits.
const (
	MaxNodes      = 3
	SecretSize    = 16
	PairingIDSize = 4
	MACSize       = 16
	// MaxNameLen bounds names in bytes (UTF-8).
	MaxNameLen = 32
	// MaxLinkLen bounds the input to the parsers.
	MaxLinkLen = 2048
)

// Platforms of a request.
const (
	PlatformAndroid = "android"
	PlatformMacOS   = "macos"
	PlatformCLI     = "cli"
)

var platforms = []string{1: PlatformAndroid, 2: PlatformMacOS, 3: PlatformCLI}

// ValidPlatform reports whether p is a platform a request can carry.
func ValidPlatform(p string) bool { return platformByte(p) != 0 }

func platformByte(p string) byte {
	for i, x := range platforms {
		if x != "" && x == p {
			return byte(i)
		}
	}
	return 0
}

// requestDomain separates the authenticity code from any other use of
// HMAC-SHA256 (the key, the pairing secret, is used for nothing else).
const requestDomain = "kvn-admin-request-v1"

var (
	b64      = base64.RawURLEncoding.Strict()
	keyIDRe  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	pairIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	errShort = errors.New("adminlink: truncated")
)

// Invite is the content of an admin invite.
type Invite struct {
	RootKey   ed25519.PublicKey
	PairingID string // 8 hex digits
	Secret    []byte
	ExpiresAt time.Time // second precision, UTC
	// SSH: server login (SSH) is offered to the new device.
	SSH bool
	// ClusterName (may be empty) and DeviceName (a suggestion, may be
	// empty) are for showing only.
	ClusterName string
	DeviceName  string
	// PeerUUID is the VLESS credential of the node-to-node user.
	PeerUUID string
	Nodes    []Node
}

// Node is how to reach one node's admin listener inside VLESS: its ID and
// its VLESS + Reality parameters.
type Node struct {
	ID string // node ID, 16 hex digits
	invite.Node
}

// ClusterID is derived from the root key.
func (i *Invite) ClusterID() string { return string(state.KeyIDOf(i.RootKey)) }

// Request is the content of a request.
type Request struct {
	ClusterID string
	PairingID string
	AdminKey  ed25519.PublicKey
	// SSHKey is the new device's SSH public key (nil: none).
	SSHKey   ed25519.PublicKey
	Platform string
	Name     string
	// MAC is the authenticity code (Seal sets it).
	MAC []byte
}

// KeyID is the ID of the requested admin key.
func (r *Request) KeyID() string { return string(state.KeyIDOf(r.AdminKey)) }

// Fingerprint is the requested admin key's ID as people compare it.
func (r *Request) Fingerprint() string { return Fingerprint(r.KeyID()) }

// Fingerprint renders a key ID (16 hex digits) in groups of four:
// "a1b2 c3d4 e5f6 0718". Anything else is returned as is.
func Fingerprint(keyID string) string {
	if !keyIDRe.MatchString(keyID) {
		return keyID
	}
	return keyID[0:4] + " " + keyID[4:8] + " " + keyID[8:12] + " " + keyID[12:16]
}

// NewPairingID returns a random pairing ID.
func NewPairingID() string {
	var b [PairingIDSize]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// NewSecret returns a random pairing secret.
func NewSecret() []byte {
	b := make([]byte, SecretSize)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// ValidName reports whether s can be a device name: 1..MaxNameLen bytes of
// UTF-8, no control or formatting characters (they could make a name look
// like another on the confirmation screen), no surrounding spaces.
func ValidName(s string) bool { return s != "" && validText(s) }

func validText(s string) bool {
	if len(s) > MaxNameLen || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// CleanName makes s fit a name field: characters a name may not hold are
// dropped, spaces trimmed, and it is cut to MaxNameLen bytes on a
// character boundary. The result may be empty.
func CleanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	for len(out) > MaxNameLen {
		_, n := utf8.DecodeLastRuneInString(out)
		out = strings.TrimSpace(out[:len(out)-n])
	}
	return out
}

func (n *Node) validate() error {
	if !keyIDRe.MatchString(n.ID) {
		return fmt.Errorf("adminlink: bad node id %q", n.ID)
	}
	if err := n.Node.Validate(); err != nil {
		return fmt.Errorf("adminlink: %w", err)
	}
	return nil
}

func validExpiry(t time.Time) bool {
	return t.Unix() > 0 && t.Unix() <= 0xFFFFFFFF && t.Nanosecond() == 0
}

func (i *Invite) validate() error {
	switch {
	case len(i.RootKey) != ed25519.PublicKeySize:
		return errors.New("adminlink: bad root key")
	case !pairIDRe.MatchString(i.PairingID):
		return errors.New("adminlink: bad pairing id")
	case len(i.Secret) != SecretSize:
		return errors.New("adminlink: bad pairing secret")
	case !validExpiry(i.ExpiresAt):
		return errors.New("adminlink: bad expiry")
	case !validText(i.ClusterName):
		return errors.New("adminlink: bad cluster name")
	case !validText(i.DeviceName):
		return errors.New("adminlink: bad device name")
	case !uuidRe.MatchString(i.PeerUUID):
		return errors.New("adminlink: bad peer uuid")
	case len(i.Nodes) == 0 || len(i.Nodes) > MaxNodes:
		return fmt.Errorf("adminlink: %d nodes (want 1..%d)", len(i.Nodes), MaxNodes)
	}
	for k := range i.Nodes {
		if err := i.Nodes[k].validate(); err != nil {
			return err
		}
	}
	return nil
}

// Encode renders the invite link.
func (i *Invite) Encode() (string, error) {
	if err := i.validate(); err != nil {
		return "", err
	}
	var b bytes.Buffer
	str := func(s string) { b.WriteByte(byte(len(s))); b.WriteString(s) }
	hexb := func(s string) { h, _ := hex.DecodeString(s); b.Write(h) }
	b.WriteByte(Version)
	b.Write(i.RootKey)
	hexb(i.PairingID)
	b.Write(i.Secret)
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], uint32(i.ExpiresAt.Unix()))
	b.Write(e[:])
	var rights byte
	if i.SSH {
		rights |= 1
	}
	b.WriteByte(rights)
	str(i.ClusterName)
	str(i.DeviceName)
	hexb(strings.ReplaceAll(i.PeerUUID, "-", ""))
	b.WriteByte(byte(len(i.Nodes)))
	for _, n := range i.Nodes {
		hexb(n.ID)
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
	return InvitePrefix + b64.EncodeToString(b.Bytes()), nil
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

func (r *reader) hex(k int) (string, error) {
	p, err := r.n(k)
	return hex.EncodeToString(p), err
}

// payload checks the prefix and decodes the payload of a link.
func payload(link, prefix, what string) (*reader, error) {
	link = strings.TrimSpace(link)
	if len(link) > MaxLinkLen {
		return nil, errors.New("adminlink: link too long")
	}
	if !strings.HasPrefix(link, prefix) {
		return nil, fmt.Errorf("adminlink: not a %s link", what)
	}
	raw, err := b64.DecodeString(link[len(prefix):])
	if err != nil {
		return nil, errors.New("adminlink: bad encoding")
	}
	r := &reader{raw}
	v, err := r.byte1()
	if err != nil {
		return nil, err
	}
	if v != Version {
		return nil, fmt.Errorf("adminlink: unsupported version %d (update the app)", v)
	}
	return r, nil
}

// ParseInvite parses and validates an admin invite link. Surrounding
// whitespace is ignored.
func ParseInvite(link string) (*Invite, error) {
	r, err := payload(link, InvitePrefix, "kvn:// admin invite")
	if err != nil {
		return nil, err
	}
	inv := &Invite{}
	root, err := r.n(ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	inv.RootKey = append(ed25519.PublicKey{}, root...)
	if inv.PairingID, err = r.hex(PairingIDSize); err != nil {
		return nil, err
	}
	sec, err := r.n(SecretSize)
	if err != nil {
		return nil, err
	}
	inv.Secret = append([]byte{}, sec...)
	e, err := r.n(4)
	if err != nil {
		return nil, err
	}
	inv.ExpiresAt = time.Unix(int64(binary.BigEndian.Uint32(e)), 0).UTC()
	rights, err := r.byte1()
	if err != nil {
		return nil, err
	}
	if rights&^1 != 0 {
		return nil, errors.New("adminlink: unknown rights")
	}
	inv.SSH = rights&1 != 0
	if inv.ClusterName, err = r.str(); err != nil {
		return nil, err
	}
	if inv.DeviceName, err = r.str(); err != nil {
		return nil, err
	}
	u, err := r.hex(16)
	if err != nil {
		return nil, err
	}
	inv.PeerUUID = u[:8] + "-" + u[8:12] + "-" + u[12:16] + "-" + u[16:20] + "-" + u[20:]
	count, err := r.byte1()
	if err != nil {
		return nil, err
	}
	if count > MaxNodes {
		return nil, fmt.Errorf("adminlink: %d nodes (want 1..%d)", count, MaxNodes)
	}
	for range count {
		var n Node
		if n.ID, err = r.hex(8); err != nil {
			return nil, err
		}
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
			return nil, errors.New("adminlink: short id too long")
		}
		if n.ShortID, err = r.hex(sl); err != nil {
			return nil, err
		}
		if n.SNI, err = r.str(); err != nil {
			return nil, err
		}
		if n.Fingerprint, err = r.str(); err != nil {
			return nil, err
		}
		inv.Nodes = append(inv.Nodes, n)
	}
	if len(r.b) != 0 {
		return nil, errors.New("adminlink: trailing bytes")
	}
	if err := inv.validate(); err != nil {
		return nil, err
	}
	return inv, nil
}

func (r *Request) validate() error {
	switch {
	case !keyIDRe.MatchString(r.ClusterID):
		return errors.New("adminlink: bad cluster id")
	case !pairIDRe.MatchString(r.PairingID):
		return errors.New("adminlink: bad pairing id")
	case len(r.AdminKey) != ed25519.PublicKeySize:
		return errors.New("adminlink: bad admin key")
	case r.SSHKey != nil && len(r.SSHKey) != ed25519.PublicKeySize:
		return errors.New("adminlink: bad ssh key")
	case !ValidPlatform(r.Platform):
		return fmt.Errorf("adminlink: bad platform %q", r.Platform)
	case !ValidName(r.Name):
		return errors.New("adminlink: bad device name")
	}
	return nil
}

// body is the request payload without the code.
func (r *Request) body() []byte {
	var b bytes.Buffer
	b.WriteByte(Version)
	c, _ := hex.DecodeString(r.ClusterID)
	b.Write(c)
	p, _ := hex.DecodeString(r.PairingID)
	b.Write(p)
	b.Write(r.AdminKey)
	if r.SSHKey != nil {
		b.WriteByte(1)
		b.Write(r.SSHKey)
	} else {
		b.WriteByte(0)
	}
	b.WriteByte(platformByte(r.Platform))
	b.WriteByte(byte(len(r.Name)))
	b.WriteString(r.Name)
	return b.Bytes()
}

func (r *Request) mac(secret []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(requestDomain))
	m.Write(r.body())
	return m.Sum(nil)[:MACSize]
}

// Seal sets the authenticity code from the pairing secret.
func (r *Request) Seal(secret []byte) error {
	if err := r.validate(); err != nil {
		return err
	}
	if len(secret) != SecretSize {
		return errors.New("adminlink: bad pairing secret")
	}
	r.MAC = r.mac(secret)
	return nil
}

// Verify reports whether the authenticity code is the pairing secret's for
// every field of the request.
func (r *Request) Verify(secret []byte) bool {
	if r.validate() != nil || len(secret) != SecretSize || len(r.MAC) != MACSize {
		return false
	}
	return hmac.Equal(r.MAC, r.mac(secret))
}

// Encode renders the request link (Seal first).
func (r *Request) Encode() (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	if len(r.MAC) != MACSize {
		return "", errors.New("adminlink: the request is not sealed")
	}
	return RequestPrefix + b64.EncodeToString(append(r.body(), r.MAC...)), nil
}

// ParseRequest parses and validates a request link (not its code: Verify
// needs the pairing secret). Surrounding whitespace is ignored.
func ParseRequest(link string) (*Request, error) {
	rd, err := payload(link, RequestPrefix, "kvn:// admin request")
	if err != nil {
		return nil, err
	}
	req := &Request{}
	if req.ClusterID, err = rd.hex(8); err != nil {
		return nil, err
	}
	if req.PairingID, err = rd.hex(PairingIDSize); err != nil {
		return nil, err
	}
	k, err := rd.n(ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	req.AdminKey = append(ed25519.PublicKey{}, k...)
	flag, err := rd.byte1()
	if err != nil {
		return nil, err
	}
	switch flag {
	case 0:
	case 1:
		k, err := rd.n(ed25519.PublicKeySize)
		if err != nil {
			return nil, err
		}
		req.SSHKey = append(ed25519.PublicKey{}, k...)
	default:
		return nil, errors.New("adminlink: bad ssh flag")
	}
	pb, err := rd.byte1()
	if err != nil {
		return nil, err
	}
	if pb >= len(platforms) || platforms[pb] == "" {
		return nil, fmt.Errorf("adminlink: unknown platform %d", pb)
	}
	req.Platform = platforms[pb]
	if req.Name, err = rd.str(); err != nil {
		return nil, err
	}
	mac, err := rd.n(MACSize)
	if err != nil {
		return nil, err
	}
	req.MAC = append([]byte{}, mac...)
	if len(rd.b) != 0 {
		return nil, errors.New("adminlink: trailing bytes")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	return req, nil
}
