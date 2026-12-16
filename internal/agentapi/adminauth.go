package agentapi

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
	"net/http"
	"time"
)

// The admin API inside VLESS (docs/M3.md, 7.7; step M3.6).
//
// The same API as on DefaultAddr, served on a second loopback listener
// (DefaultVLESSAddr) that the node's xray routes to for the node-to-node
// user (kvn.peer) and the service name AdminServiceHost, and for nothing
// else. The admin reaches it with a short VLESS + Reality tunnel to the
// node (Reality authenticates the node by the public key of its
// admin-signed node record), with the peer user's credential from the
// current peering record.
//
// The peer credential is known to every node, so it only lets a request
// reach the listener: every request, reads included, is signed with an
// admin key (AdminAuth). The node accepts it if the key is the cluster root
// or holds a live grant in the node's replica, the request names this node
// and this cluster, its time is within AdminMaxClockSkew of the node's
// clock, its nonce was not seen before, and the node is still a member of
// the cluster (its own node record is live). Responses are not signed:
// Reality authenticates the node, and records carry their own signatures.

// AdminServiceHost is the service name of a node's admin listener inside
// VLESS (under ".invalid", like the client and peer names).
const AdminServiceHost = "admin.kvn.invalid"

// AdminServiceAddr is what the admin dials through the tunnel.
const AdminServiceAddr = AdminServiceHost + ":80"

// DefaultVLESSAddr is the agent's default loopback listener for the admin
// API inside VLESS.
const DefaultVLESSAddr = "127.0.0.1:7075"

// HeaderAdminAuth carries the request signature (AdminAuth.Encode).
const HeaderAdminAuth = "Kvn-Admin-Auth"

// FeatureAdminVLESS: the agent serves the admin API inside VLESS (M3.6).
const FeatureAdminVLESS = "admin_vless"

const (
	// AdminMaxClockSkew is how far a request timestamp may be from the
	// node's clock.
	AdminMaxClockSkew = 5 * time.Minute
	// AdminNonceSize is the length of a request nonce.
	AdminNonceSize = 16
	// maxAdminHeader bounds the encoded AdminAuth.
	maxAdminHeader = 1024
)

// Error codes of the admin listener inside VLESS (in the "code" field of
// the error body, with "error" the message).
const (
	CodeBadRequest   = "bad_request"
	CodeUnauthorized = "unauthorized" // not a current admin key, bad signature, stale or replayed
	CodeWrongNode    = "wrong_node"   // the request is for another node
	CodeWrongCluster = "wrong_cluster"
	CodeNodeRemoved  = "node_removed" // this node is not (or no longer) in the cluster
	CodeRateLimited  = "rate_limited"
)

// AdminMethod is the signed method of an HTTP request: "GET /v1/info".
func AdminMethod(httpMethod, path string) string { return httpMethod + " " + path }

// AdminAuth is an admin-signed request header.
type AdminAuth struct {
	// Method is AdminMethod of the request.
	Method    string `json:"method"`
	ClusterID string `json:"cluster_id"`
	// From is the admin key's ID, To the node's.
	From string `json:"from"`
	To   string `json:"to"`
	// Time is the admin's clock, Unix milliseconds.
	Time  int64  `json:"time"`
	Nonce []byte `json:"nonce"`
	Sig   []byte `json:"sig"`
}

// NewAdminAuth returns an unsigned header with the current time and a
// fresh nonce.
func NewAdminAuth(method, clusterID, from, to string, now time.Time) *AdminAuth {
	n := make([]byte, AdminNonceSize)
	if _, err := rand.Read(n); err != nil {
		panic(err)
	}
	return &AdminAuth{Method: method, ClusterID: clusterID, From: from, To: to, Time: now.UnixMilli(), Nonce: n}
}

func (a *AdminAuth) signingBytes(body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("kvn-admin-request-v1")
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
func (a *AdminAuth) Sign(priv ed25519.PrivateKey, body []byte) {
	a.Sig = ed25519.Sign(priv, a.signingBytes(body))
}

// Verify reports whether Sig is pub's signature of the request with body.
func (a *AdminAuth) Verify(pub ed25519.PublicKey, body []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, a.signingBytes(body), a.Sig)
}

// Fresh reports whether the request time is within AdminMaxClockSkew of
// now.
func (a *AdminAuth) Fresh(now time.Time) bool {
	d := now.Sub(time.UnixMilli(a.Time))
	return d <= AdminMaxClockSkew && d >= -AdminMaxClockSkew
}

// Encode renders the header value.
func (a *AdminAuth) Encode() string {
	b, _ := json.Marshal(a)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrBadAdminAuth is a malformed header.
var ErrBadAdminAuth = errors.New("admin: bad auth header")

// DecodeAdminAuth parses a header value and checks its shape for the
// request's method (AdminMethod). The header is decoded strictly: a new
// format would come with a new signing domain.
func DecodeAdminAuth(s, method string) (*AdminAuth, error) {
	if s == "" || len(s) > maxAdminHeader {
		return nil, ErrBadAdminAuth
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadAdminAuth
	}
	var a AdminAuth
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, ErrBadAdminAuth
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrBadAdminAuth
	}
	switch {
	case a.Method != method:
		return nil, fmt.Errorf("%w: method does not match the request", ErrBadAdminAuth)
	case !isKeyID(a.ClusterID), !isKeyID(a.From), !isKeyID(a.To):
		return nil, fmt.Errorf("%w: ids", ErrBadAdminAuth)
	case len(a.Nonce) != AdminNonceSize:
		return nil, fmt.Errorf("%w: nonce", ErrBadAdminAuth)
	case len(a.Sig) != ed25519.SignatureSize:
		return nil, fmt.Errorf("%w: sig", ErrBadAdminAuth)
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

// AdminSigner returns a Client.Sign function that signs each request with
// priv (its ID: from) for the node to in cluster clusterID, at now().
func AdminSigner(priv ed25519.PrivateKey, clusterID, from, to string, now func() time.Time) func(*http.Request, []byte) {
	return func(req *http.Request, body []byte) {
		auth := NewAdminAuth(AdminMethod(req.Method, req.URL.Path), clusterID, from, to, now())
		auth.Sign(priv, body)
		req.Header.Set(HeaderAdminAuth, auth.Encode())
	}
}
