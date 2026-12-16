package state

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
)

// EnrollObs is a node's signed observation that an app enrolled as a
// device with an invite (docs/M3.md, 5.2): the device key it proved, the
// hash of the invite token it presented and the expiry of that invite, and
// when (the author's clock, Unix ms). The node that accepts an enrollment
// makes it; every node keeps and passes on the observations it retains
// (RetainEnrollments), and which enrollment of a device is in force is
// computed from them and the device record (ComputeEnrollment), the same
// on every node that holds the same observations.
//
// InviteExpires (Unix ms of the invite's expiry, from the admin-signed
// device record the node enrolled against) is not in the original design:
// it gives every invite a fixed rank that all its observations share, so
// the bound on stored invites is a pure function of the observations
// (docs/M3.md, "Реализация M3.3").
type EnrollObs struct {
	NodeID        string `json:"node_id"`
	DeviceID      string `json:"device_id"`
	DeviceKey     []byte `json:"device_key"`
	TokenHash     []byte `json:"token_hash"`
	InviteExpires int64  `json:"invite_expires"`
	EnrolledAt    int64  `json:"enrolled_at"`
	Sig           []byte `json:"sig"`
}

// Retention bounds, the same on every node (so an observation one node
// drops is dropped by all and does not bounce between them).
const (
	// EnrollKeysPerInvite: per invite, the earliest distinct device keys
	// kept: the one in force and up to three competing ones.
	EnrollKeysPerInvite = 4
	// EnrollInvitesPerDevice: per device, the invites kept besides the
	// current one: those with the latest expiry.
	EnrollInvitesPerDevice = 4
)

func (o *EnrollObs) signingBytes() []byte {
	var b bytes.Buffer
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	u64 := func(v int64) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(v))
		b.Write(n[:])
	}
	b.WriteString("kvn-enrollment-v1")
	field([]byte(o.NodeID))
	field([]byte(o.DeviceID))
	field(o.DeviceKey)
	field(o.TokenHash)
	u64(o.InviteExpires)
	u64(o.EnrolledAt)
	return b.Bytes()
}

// ID identifies the observation by its content (everything signed): hex of
// the SHA-256. Two signatures of the same content (only a misbehaving
// author makes two) are one observation; the smaller signature is kept.
func (o *EnrollObs) ID() string {
	sum := sha256.Sum256(o.signingBytes())
	return hex.EncodeToString(sum[:])
}

// Sign sets Sig with the node key.
func (o *EnrollObs) Sign(priv ed25519.PrivateKey) {
	o.Sig = ed25519.Sign(priv, o.signingBytes())
}

// Verify reports whether Sig is pub's signature and pub is the key of the
// observation's node.
func (o *EnrollObs) Verify(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && string(KeyIDOf(pub)) == o.NodeID &&
		ed25519.Verify(pub, o.signingBytes(), o.Sig)
}

// Errors of CheckEnrollObs.
var (
	ErrEnrollObsMalformed = errors.New("enrollment observation: malformed")
	ErrEnrollObsSignature = errors.New("enrollment observation: bad signature")
)

// WellFormed checks the shape of an observation (no signature check).
func (o *EnrollObs) WellFormed() bool {
	return reportNodeRe.MatchString(o.NodeID) && reportDeviceRe.MatchString(o.DeviceID) &&
		len(o.DeviceKey) == ed25519.PublicKeySize && len(o.TokenHash) == sha256.Size &&
		o.EnrolledAt > 0 && o.InviteExpires >= 0 && len(o.Sig) == ed25519.SignatureSize
}

// CheckEnrollObs verifies an observation with its node's key.
func CheckEnrollObs(o EnrollObs, key ed25519.PublicKey) error {
	if !o.WellFormed() {
		return ErrEnrollObsMalformed
	}
	if !o.Verify(key) {
		return ErrEnrollObsSignature
	}
	return nil
}

// InviteRef identifies a device's current invite: the token hash and the
// expiry (Unix ms) of the admin-signed device record.
type InviteRef struct {
	TokenHash []byte
	Expires   int64
}

// matches reports whether o was made with invite i.
func (i *InviteRef) matches(o EnrollObs) bool {
	return i != nil && o.InviteExpires == i.Expires && bytes.Equal(o.TokenHash, i.TokenHash)
}

// compareObs is the total order on the observations of one invite:
// earliest first (enrolled_at, then node ID, then device key, then
// signature). Observations of one invite equal in all four are the same
// observation.
func compareObs(a, b EnrollObs) int {
	if c := cmp.Compare(a.EnrolledAt, b.EnrolledAt); c != 0 {
		return c
	}
	if c := cmp.Compare(a.NodeID, b.NodeID); c != 0 {
		return c
	}
	if c := bytes.Compare(a.DeviceKey, b.DeviceKey); c != 0 {
		return c
	}
	return bytes.Compare(a.Sig, b.Sig)
}

type inviteKey struct {
	token   string
	expires int64
}

func inviteOf(o EnrollObs) inviteKey { return inviteKey{string(o.TokenHash), o.InviteExpires} }

// compareInvites ranks invites: the latest expiry first, then the greater
// token hash. The rank is fixed per invite (all its observations carry it).
func compareInvites(a, b inviteKey) int {
	if c := cmp.Compare(b.expires, a.expires); c != 0 {
		return c
	}
	return cmp.Compare(b.token, a.token)
}

// RetainEnrollments returns the observations of one device to keep, given
// every valid observation of it held or offered (obs) and the device's
// current invite (nil: none, e.g. the device is revoked):
//
//  1. per invite (token hash and expiry), the observations sorted by
//     compareObs, the first one of each device key (duplicates of one
//     key, e.g. the same app enrolling on two nodes, count as one: the
//     earliest), at most EnrollKeysPerInvite keys;
//  2. the invites ranked by compareInvites: the first
//     EnrollInvitesPerDevice of them, and the current invite.
//
// The result is sorted (invites by rank, the current one included where it
// ranks; within an invite by compareObs). For a fixed current invite this
// is a "top k by a fixed order" selection on every level, so for any sets
// A and B: Retain(A ∪ B) = Retain(Retain(A) ∪ B). A node's retained set is
// therefore a pure function of all the observations it was ever offered
// (and the current invite), whatever the order and the duplicates, and an
// observation it dropped is recognised as not needed when offered again.
func RetainEnrollments(obs []EnrollObs, current *InviteRef) []EnrollObs {
	groups := map[inviteKey][]EnrollObs{}
	for _, o := range obs {
		k := inviteOf(o)
		groups[k] = append(groups[k], o)
	}
	keys := make([]inviteKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareInvites)
	var out []EnrollObs
	for i, k := range keys {
		isCurrent := current != nil && k.expires == current.Expires && k.token == string(current.TokenHash)
		if i >= EnrollInvitesPerDevice && !isCurrent {
			continue
		}
		g := groups[k]
		slices.SortFunc(g, compareObs)
		var kept []EnrollObs
		for _, o := range g {
			if len(kept) == EnrollKeysPerInvite {
				break
			}
			if !slices.ContainsFunc(kept, func(x EnrollObs) bool { return bytes.Equal(x.DeviceKey, o.DeviceKey) }) {
				kept = append(kept, o)
			}
		}
		out = append(out, kept...)
	}
	return out
}

// EnrollState is the enrollment of one device as computed from its
// retained observations and its record.
type EnrollState struct {
	// InForce is the enrollment in force: with a current invite, the
	// earliest observation of that invite (nil if no app has enrolled with
	// it yet); without one (revoked device), the earliest observation of
	// the highest ranked invite.
	InForce *EnrollObs
	// Superseded are the other device keys (distinct, not InForce's), in
	// retained order: installations that lost access by a reset or that
	// competed for the same invite and lost.
	Superseded [][]byte
	// Conflict: another key enrolled with the current invite too (the link
	// was used twice, on nodes that had not heard of each other yet).
	Conflict bool
}

// SortEnrollments sorts observations of one device as RetainEnrollments
// returns them: invites by rank, within an invite earliest first.
func SortEnrollments(obs []EnrollObs) {
	slices.SortFunc(obs, func(a, b EnrollObs) int {
		if c := compareInvites(inviteOf(a), inviteOf(b)); c != 0 {
			return c
		}
		return compareObs(a, b)
	})
}

// ComputeEnrollment computes a device's enrollment from its retained
// observations and its current invite. The order of retained does not
// matter.
func ComputeEnrollment(retained []EnrollObs, current *InviteRef) EnrollState {
	sorted := slices.Clone(retained)
	SortEnrollments(sorted)
	var st EnrollState
	for i, o := range sorted {
		if current == nil || current.matches(o) {
			// Sorted: the first is the earliest of the current invite (of
			// the highest ranked invite without one).
			st.InForce = &sorted[i]
			break
		}
	}
	for _, o := range sorted {
		if st.InForce != nil && bytes.Equal(o.DeviceKey, st.InForce.DeviceKey) {
			continue
		}
		if current.matches(o) {
			st.Conflict = true
		}
		if !slices.ContainsFunc(st.Superseded, func(k []byte) bool { return bytes.Equal(k, o.DeviceKey) }) {
			st.Superseded = append(st.Superseded, o.DeviceKey)
		}
	}
	return st
}
