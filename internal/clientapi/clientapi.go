// Package clientapi defines the client API of kvn-agent: what the app
// calls on a node through its VLESS tunnel (docs/M2.md, section 3). It is
// shared by the agent and the client core (kvn/core), so the wire format
// exists once.
//
// Transport: HTTP/1.1 + JSON to ServiceAddr inside the tunnel. The node's
// xray routes that name to one of two loopback listeners of the agent,
// chosen by the VLESS user the request arrived as:
//
//   - the enrollment listener (only the enrollment user reaches it):
//     enroll and status;
//   - the device listener (every other VLESS user, i.e. a device's own
//     credentials): profile and status.
//
// So profile, the only call besides enroll that returns credentials,
// cannot be reached with the enrollment credentials from an invite link.
//
// Every request is signed with the device key (Ed25519). The signature
// covers the method, cluster ID, target node, device ID, a timestamp and a
// random nonce; the agent rejects stale timestamps and repeated nonces.
package clientapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"kvn/internal/state"
)

// ServiceHost is the reserved name of the client API inside the tunnel.
// ".invalid" is reserved by RFC 2606/6761 and never resolves, so the name
// cannot collide with a real site, and if routing on a node ever failed
// to match it, the connection would fail instead of leaving the node.
const ServiceHost = "api.kvn.invalid"

// ServiceAddr is what the app dials through the tunnel.
const ServiceAddr = ServiceHost + ":80"

// HTTP paths.
const (
	PathEnroll  = "/v1/enroll"
	PathProfile = "/v1/profile"
	PathStatus  = "/v1/status"
)

// Methods, as signed.
const (
	MethodEnroll  = "enroll"
	MethodProfile = "profile"
	MethodStatus  = "status"
)

const (
	// MaxRequestBody bounds a request body on the agent.
	MaxRequestBody = 4 << 10
	// MaxResponseBody bounds a response body on the app.
	MaxResponseBody = 1 << 20
	// MaxClockSkew is how far a request timestamp may be from the node's
	// clock.
	MaxClockSkew = 5 * time.Minute
	// NonceSize is the length of a request nonce.
	NonceSize = 16
)

// Request is a device-signed call. Enroll additionally carries the device
// public key and the invite token; NodeID is empty for enroll (an invite
// is not bound to one node).
type Request struct {
	Method    string `json:"method"`
	ClusterID string `json:"cluster_id"`
	NodeID    string `json:"node_id,omitempty"`
	DeviceID  string `json:"device_id"`
	// Time is the client's clock, Unix milliseconds.
	Time      int64  `json:"time"`
	Nonce     []byte `json:"nonce"`
	DeviceKey []byte `json:"device_key,omitempty"`
	Token     []byte `json:"token,omitempty"`
	Sig       []byte `json:"sig"`
}

// NewRequest returns an unsigned request with the current time and a fresh
// nonce.
func NewRequest(method, clusterID, nodeID, deviceID string, now time.Time) *Request {
	n := make([]byte, NonceSize)
	if _, err := rand.Read(n); err != nil {
		panic(err)
	}
	return &Request{Method: method, ClusterID: clusterID, NodeID: nodeID, DeviceID: deviceID,
		Time: now.UnixMilli(), Nonce: n}
}

func (r *Request) signingBytes() []byte {
	var b bytes.Buffer
	b.WriteString("kvn-client-request-v1")
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	field([]byte(r.Method))
	field([]byte(r.ClusterID))
	field([]byte(r.NodeID))
	field([]byte(r.DeviceID))
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(r.Time))
	b.Write(t[:])
	field(r.Nonce)
	field(r.DeviceKey)
	field(r.Token)
	return b.Bytes()
}

// Sign sets Sig.
func (r *Request) Sign(priv ed25519.PrivateKey) { r.Sig = ed25519.Sign(priv, r.signingBytes()) }

// Verify reports whether Sig is pub's signature of the request.
func (r *Request) Verify(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, r.signingBytes(), r.Sig)
}

// ErrBadRequest wraps shape errors of a request.
var ErrBadRequest = errors.New("bad request")

// CheckShape validates the fields of a request for method, before any
// lookup or signature check.
func (r *Request) CheckShape(method string, validID func(string) bool) error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrBadRequest, what) }
	switch {
	case r.Method != method:
		return bad("method does not match the path")
	case len(r.ClusterID) != 16:
		return bad("cluster_id")
	case !validID(r.DeviceID):
		return bad("device_id")
	case len(r.Nonce) != NonceSize:
		return bad("nonce")
	case len(r.Sig) != ed25519.SignatureSize:
		return bad("sig")
	}
	if method == MethodEnroll {
		if r.NodeID != "" || len(r.DeviceKey) != ed25519.PublicKeySize || len(r.Token) == 0 || len(r.Token) > 64 {
			return bad("enroll fields")
		}
		return nil
	}
	if len(r.NodeID) != 16 || r.DeviceKey != nil || r.Token != nil {
		return bad("node_id or enroll-only fields")
	}
	return nil
}

// Fresh reports whether the request time is within MaxClockSkew of now.
func (r *Request) Fresh(now time.Time) bool {
	d := now.Sub(time.UnixMilli(r.Time))
	return d <= MaxClockSkew && d >= -MaxClockSkew
}

// Device states.
const (
	StateActive    = "active"
	StatePaused    = "paused"
	StateRevoked   = "revoked"
	StateExpired   = "expired"
	StateOverQuota = "over_quota"
	// StateBlocked covers the remaining reasons (device limit, missing
	// policy or client): access is off and only the admin can fix it.
	StateBlocked = "blocked"
)

// Reasons (machine-readable, stable).
const (
	ReasonNone          = ""
	ReasonClientPaused  = "client_paused"
	ReasonClientRevoked = "client_revoked"
	ReasonDeviceRevoked = "device_revoked"
	// ReasonDeviceReset (state revoked): the admin gave the device a new
	// invite with --reset; access moved to the installation that uses it
	// (or will). Sent only to the key the device enrolled with before.
	ReasonDeviceReset   = "device_reset"
	ReasonExpired       = "expired"
	ReasonQuota         = "quota_exceeded"
	ReasonDeviceLimit   = "device_limit"
	ReasonPolicyMissing = "policy_missing"
	ReasonClientMissing = "client_missing"
	ReasonUnknown       = "unknown"
)

// Status is a device's access state.
type Status struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// Usage is the traffic the node knows of for the current period.
type Usage struct {
	Period     string `json:"period"`
	DeviceUp   uint64 `json:"device_up"`
	DeviceDown uint64 `json:"device_down"`
	// ClientUsed is up+down of all the client's devices: what the quota
	// is checked against.
	ClientUsed uint64 `json:"client_used"`
}

// Profile is the answer to enroll and profile. Records are raw
// admin-signed records (the cluster settings, every node, the device, its
// client and policy, and every admin grant or revocation), so the app
// verifies them against the root key it trusts; everything else is the
// serving node's observation.
type Profile struct {
	ClusterID string         `json:"cluster_id"`
	RootKey   []byte         `json:"root_key"`
	NodeID    string         `json:"node_id"`
	DeviceID  string         `json:"device_id"`
	Records   []state.Record `json:"records"`
	Usage     Usage          `json:"usage"`
	Status    Status         `json:"status"`
	// RootChange is set when the request named another cluster ID than
	// the node's: the node moved to a new root key (root recovery).
	RootChange *RootChange `json:"root_change,omitempty"`
}

// StatusResponse is the answer to status: never credentials.
type StatusResponse struct {
	DeviceID string `json:"device_id"`
	Status   Status `json:"status"`
}

// RootChange is the serving node's statement, signed with its node key,
// that its cluster root key is now RootKey. It covers the nonce of the
// request it answers, so it cannot be replayed to another request. The app
// accepts it only from a node whose node key it learned from records
// verified under the root it already trusts.
type RootChange struct {
	NodeID  string `json:"node_id"`
	RootKey []byte `json:"root_key"`
	Sig     []byte `json:"sig"`
}

func rootChangeBytes(nodeID string, root, nonce []byte) []byte {
	var b bytes.Buffer
	b.WriteString("kvn-root-change-v1")
	for _, p := range [][]byte{[]byte(nodeID), root, nonce} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	return b.Bytes()
}

// SignRootChange returns a node's root change statement for a request.
func SignRootChange(nodeKey ed25519.PrivateKey, nodeID string, root ed25519.PublicKey, nonce []byte) *RootChange {
	return &RootChange{NodeID: nodeID, RootKey: append([]byte{}, root...),
		Sig: ed25519.Sign(nodeKey, rootChangeBytes(nodeID, root, nonce))}
}

// Verify checks the statement against the node key and request nonce.
func (c *RootChange) Verify(nodeKey ed25519.PublicKey, nonce []byte) bool {
	return len(nodeKey) == ed25519.PublicKeySize && len(c.RootKey) == ed25519.PublicKeySize &&
		ed25519.Verify(nodeKey, rootChangeBytes(c.NodeID, c.RootKey, nonce), c.Sig)
}

// Error codes of failed calls.
const (
	CodeBadRequest    = "bad_request"
	CodeInviteInvalid = "invite_invalid" // unknown device, no invite or wrong token
	CodeInviteExpired = "invite_expired" // only after the token matched
	CodeInviteUsed    = "invite_used"    // only after the token matched
	// CodeRateLimited: too many signed requests of one device key in the
	// replay window (enroll: of one device ID with its valid token). Wrong
	// tokens are never rate limited (docs/M2.md, 3.3).
	CodeRateLimited  = "rate_limited"
	CodeUnauthorized = "unauthorized" // not enrolled, bad signature, stale or replayed
	// CodeDeviceReset: profile signed with a key the device no longer has
	// access with (the admin reset it; status says ReasonDeviceReset).
	CodeDeviceReset = "device_reset"
	CodeWrongNode   = "wrong_node"
	CodeInternal    = "internal"
)

// Error is the body of a non-200 response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"error"`
}

func (e *Error) Error() string { return "client api: " + e.Code + ": " + e.Message }

// DecodeStrict decodes exactly one JSON value into v, rejecting unknown
// fields and trailing data.
func DecodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
