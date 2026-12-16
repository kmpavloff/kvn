// Package peerapi defines the node-to-node API of kvn-agent (docs/M3.md,
// 3.2-3.5): how a node exchanges records with its neighbours.
//
// Transport: HTTP/1.1 + JSON inside VLESS + Reality, like the client API.
// The calling node sends a plain HTTP request for
// http://<neighbour-node-id>.peer.kvn.invalid/<path> to the HTTP proxy
// inbound of its own xray (loopback only); xray routes that name, and only
// that name, to the VLESS outbound of that neighbour, made from the
// neighbour's admin-signed node record (Reality authenticates the
// neighbour). The neighbour's xray routes the reserved peer user, and only
// it, to the agent's loopback peer listener.
//
// Every request is signed with the caller's node key: the signature covers
// the method, cluster ID, caller, addressee, time, a random nonce and the
// SHA-256 of the body. The addressee checks the caller's key against the
// caller's live node record, the time against its clock and the nonce
// against a replay cache. Responses are not signed: what they carry is
// checked on its own (records by their admin signatures).
//
// Message bodies are decoded leniently: unknown fields are ignored, so a
// later version can add optional sections (node reports in M3.2,
// enrollment observations in M3.3) to these messages without breaking older
// agents. Each side announces in Features what it understands, and a newer
// agent sends a new section only to a neighbour that announced it.
package peerapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"kvn/internal/state"
)

// Domain is the reserved parent of the neighbours' service names. Like
// the client API's name it is under ".invalid": it never resolves, so a
// routing mistake fails instead of leaving the node.
const Domain = "peer.kvn.invalid"

// Host is the service name of a neighbour's peer listener.
func Host(nodeID string) string { return nodeID + "." + Domain }

// HTTP paths.
const (
	PathSync = "/v1/peer/sync"
	PathPush = "/v1/peer/push"
)

// Methods, as signed.
const (
	MethodSync = "sync"
	MethodPush = "push"
)

// HeaderAuth carries the request signature (Auth.Encode).
const HeaderAuth = "Kvn-Peer-Auth"

const (
	// MaxBody bounds a request and a response body.
	MaxBody = 4 << 20
	// CallTimeout bounds one call.
	CallTimeout = 15 * time.Second
	// MaxClockSkew is how far a request timestamp may be from the
	// addressee's clock.
	MaxClockSkew = 5 * time.Minute
	// NonceSize is the length of a request nonce.
	NonceSize = 16
	// maxHeader bounds the encoded Auth.
	maxHeader = 1024
)

// Features announced in sync messages.
const (
	// FeatureRecords: admin-signed records (M3.1).
	FeatureRecords = "records"
	// FeatureReports: node reports (M3.2, docs/M3.md 4.2): the report
	// sections of the messages below.
	FeatureReports = "reports"
	// FeatureEnrollObs: enrollment observations (M3.3, docs/M3.md 5.2):
	// the observation sections of the messages below.
	FeatureEnrollObs = "enroll_obs"
)

// HasFeature reports whether features announces f.
func HasFeature(features []string, f string) bool {
	for _, x := range features {
		if x == f {
			return true
		}
	}
	return false
}

// Auth is a node-signed request header.
type Auth struct {
	Method    string `json:"method"`
	ClusterID string `json:"cluster_id"`
	From      string `json:"from"`
	To        string `json:"to"`
	// Time is the caller's clock, Unix milliseconds.
	Time  int64  `json:"time"`
	Nonce []byte `json:"nonce"`
	Sig   []byte `json:"sig"`
}

// NewAuth returns an unsigned header with the current time and a fresh
// nonce.
func NewAuth(method, clusterID, from, to string, now time.Time) *Auth {
	n := make([]byte, NonceSize)
	if _, err := rand.Read(n); err != nil {
		panic(err)
	}
	return &Auth{Method: method, ClusterID: clusterID, From: from, To: to, Time: now.UnixMilli(), Nonce: n}
}

func (a *Auth) signingBytes(body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("kvn-peer-request-v1")
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	field([]byte(a.Method))
	field([]byte(a.ClusterID))
	field([]byte(a.From))
	field([]byte(a.To))
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(a.Time))
	b.Write(t[:])
	field(a.Nonce)
	sum := sha256.Sum256(body)
	field(sum[:])
	return b.Bytes()
}

// Sign sets Sig for a request with the given body.
func (a *Auth) Sign(priv ed25519.PrivateKey, body []byte) {
	a.Sig = ed25519.Sign(priv, a.signingBytes(body))
}

// Verify reports whether Sig is pub's signature of the request with body.
func (a *Auth) Verify(pub ed25519.PublicKey, body []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, a.signingBytes(body), a.Sig)
}

// Fresh reports whether the request time is within MaxClockSkew of now.
func (a *Auth) Fresh(now time.Time) bool {
	d := now.Sub(time.UnixMilli(a.Time))
	return d <= MaxClockSkew && d >= -MaxClockSkew
}

// Encode renders the header value.
func (a *Auth) Encode() string {
	b, _ := json.Marshal(a)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrBadAuth is a malformed header.
var ErrBadAuth = errors.New("peer: bad auth header")

// DecodeAuth parses a header value and checks its shape for method
// (cluster and node IDs are key IDs: 16 hex digits). The header is decoded
// strictly; a new header format would come with a new signing domain.
func DecodeAuth(s, method string) (*Auth, error) {
	if s == "" || len(s) > maxHeader {
		return nil, ErrBadAuth
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadAuth
	}
	var a Auth
	if err := DecodeStrict(bytes.NewReader(raw), &a); err != nil {
		return nil, ErrBadAuth
	}
	switch {
	case a.Method != method:
		return nil, fmt.Errorf("%w: method does not match the path", ErrBadAuth)
	case !isKeyID(a.ClusterID), !isKeyID(a.From), !isKeyID(a.To):
		return nil, fmt.Errorf("%w: ids", ErrBadAuth)
	case len(a.Nonce) != NonceSize:
		return nil, fmt.Errorf("%w: nonce", ErrBadAuth)
	case len(a.Sig) != ed25519.SignatureSize:
		return nil, fmt.Errorf("%w: sig", ErrBadAuth)
	}
	return &a, nil
}

// isKeyID: 16 lowercase hex digits (state.KeyIDOf).
func isKeyID(s string) bool {
	if len(s) != 16 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SyncRequest carries the caller's digests. Optional sections (M3.2 node
// reports, M3.3 enrollment observations, docs/M3.md 3.7) are sent only to
// a neighbour that announced the feature.
type SyncRequest struct {
	Features []string     `json:"features,omitempty"`
	Digest   state.Digest `json:"digest"`
	// ReportDigest: the node reports the caller holds (feature reports).
	// Absent from a caller that announces reports: it holds none.
	ReportDigest state.ReportDigest `json:"report_digest,omitempty"`
	// ObsDigest: the IDs of the enrollment observations the caller holds
	// and passes on (feature enroll_obs). Absent: it holds none.
	ObsDigest []string `json:"obs_digest,omitempty"`
	// Introduce is the caller's own node record and, if an admin other
	// than the root signed it, that admin's grant: a neighbour that does
	// not know the caller yet (a node just added) applies them, by their
	// admin signatures, before it checks the request signature.
	Introduce []state.Record `json:"introduce,omitempty"`
}

// SyncResponse returns what the caller lacks or holds a losing version of,
// and the addressee's digests, so the caller can push what it lacks.
type SyncResponse struct {
	Features []string       `json:"features,omitempty"`
	Missing  []state.Record `json:"missing"`
	// More: Missing (or Reports) was cut to fit the message; the rest
	// comes next round.
	More   bool         `json:"more,omitempty"`
	Digest state.Digest `json:"digest"`
	// Reports the caller lacks or holds an older one of, and the reports
	// the addressee holds (feature reports, only to a caller that
	// announced it).
	Reports      []state.NodeReport `json:"reports,omitempty"`
	ReportDigest state.ReportDigest `json:"report_digest,omitempty"`
	// Obs: enrollment observations the caller lacks, and the IDs of those
	// the addressee holds (feature enroll_obs, only to a caller that
	// announced it).
	Obs       []state.EnrollObs `json:"obs,omitempty"`
	ObsDigest []string          `json:"obs_digest,omitempty"`
}

// PushRequest carries what the addressee lacks.
type PushRequest struct {
	Records []state.Record `json:"records"`
	// Reports: feature reports, only to a neighbour that announced it.
	Reports []state.NodeReport `json:"reports,omitempty"`
	// Obs: feature enroll_obs, only to a neighbour that announced it.
	Obs []state.EnrollObs `json:"obs,omitempty"`
}

// Rejection explains why one record was not applied.
type Rejection struct {
	Kind  string `json:"kind,omitempty"`
	ID    string `json:"id,omitempty"`
	Error string `json:"error"`
}

// PushResponse reports the outcome of a push.
type PushResponse struct {
	Applied  int         `json:"applied"`
	Rejected []Rejection `json:"rejected,omitempty"`
	// The outcome for the pushed reports (feature reports): how many
	// superseded what the addressee held, and those it refused (Kind
	// "report", ID the report's node).
	ReportsApplied  int         `json:"reports_applied,omitempty"`
	ReportsRejected []Rejection `json:"reports_rejected,omitempty"`
	// The outcome for the pushed observations (feature enroll_obs): how
	// many the addressee now retains that it did not, and those it refused
	// (Kind "enroll_obs", ID the observation's ID). An observation it does
	// not need (outside the bounds, of a device or node it does not know)
	// is neither.
	ObsApplied  int         `json:"obs_applied,omitempty"`
	ObsRejected []Rejection `json:"obs_rejected,omitempty"`
}

// Error codes of failed calls.
const (
	CodeBadRequest   = "bad_request"
	CodeUnauthorized = "unauthorized" // unknown or removed caller, bad signature, stale or replayed
	// CodeWrongCluster: the request names another cluster: the two nodes
	// are on different root keys (a partial root recovery).
	CodeWrongCluster = "wrong_cluster"
	CodeWrongNode    = "wrong_node" // the request is for another node
	CodeRateLimited  = "rate_limited"
	CodeInternal     = "internal"
)

// Error is the body of a non-200 response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// DecodeStrict decodes exactly one JSON value into v, rejecting unknown
// fields and trailing data (for the auth header).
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

// Decode decodes exactly one JSON value into v, ignoring unknown fields
// (message bodies; see the package comment).
func Decode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
