package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/policy"
	"kvn/internal/state"
	"kvn/internal/store"
)

// Client API (docs/M2.md, section 3; wire format in package clientapi).
//
// Two loopback listeners, each with its own mux and no admin method:
//
//   - EnrollHandler: enroll and status. xray routes only the enrollment
//     user's requests for clientapi.ServiceHost here.
//   - ClientHandler: profile and status. xray routes every other VLESS
//     user (devices with their own credentials) here.
//
// The agent cannot tell which device's VLESS user a request on the device
// listener came from, only that it was some device user: a profile request
// must be signed by the device's enrolled key, so getting a device's
// credentials there takes both some valid device credentials and that
// device's private key. With the enrollment credentials of a link alone,
// credentials come only out of a successful enroll.

const (
	// enrollRetryWindow is how long after an enrollment the same app (same
	// token, same device key, proved by its signature) may enroll again
	// and get the same answer, so a lost response does not burn the invite.
	enrollRetryWindow = 15 * time.Minute
	// Failed enroll attempts allowed per device ID (unknown IDs share one
	// budget) and in total, per failWindow.
	failPerDevice = 10
	failGlobal    = 100
	failWindow    = 10 * time.Minute
	// maxNonces bounds the replay cache; only requests with a valid device
	// signature add to it.
	maxNonces = 100_000
)

// clientState is the client API part of the agent.
type clientState struct {
	enrollMu sync.Mutex
	enrolled map[string]store.Enrollment
	fails    *failLimiter
	nonces   *nonceCache
}

func (a *Agent) loadEnrollments() error {
	es, err := a.opt.Store.LoadEnrollments()
	if err != nil {
		return err
	}
	a.cs = clientState{
		enrolled: map[string]store.Enrollment{},
		fails:    newFailLimiter(failPerDevice, failGlobal, failWindow),
		nonces:   &nonceCache{m: map[string]time.Time{}, max: maxNonces},
	}
	for _, e := range es {
		a.cs.enrolled[e.DeviceID] = e
	}
	return nil
}

// enrollment returns a device's enrollment, if any.
func (a *Agent) enrollment(deviceID string) (store.Enrollment, bool) {
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	e, ok := a.cs.enrolled[deviceID]
	return e, ok
}

// EnrollHandler serves the enrollment listener: enroll and status.
func (a *Agent) EnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+clientapi.PathEnroll, a.serveClient(clientapi.MethodEnroll, a.enroll))
	mux.HandleFunc("POST "+clientapi.PathStatus, a.serveClient(clientapi.MethodStatus, a.clientStatus))
	return mux
}

// ClientHandler serves the device listener: profile and status.
func (a *Agent) ClientHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+clientapi.PathProfile, a.serveClient(clientapi.MethodProfile, a.profile))
	mux.HandleFunc("POST "+clientapi.PathStatus, a.serveClient(clientapi.MethodStatus, a.clientStatus))
	return mux
}

// NewClientServer is the HTTP server for a client API listener: every
// input is untrusted, so bodies, headers and time are bounded.
func NewClientServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

// apiErr is a client API failure with its HTTP status.
type apiErr struct {
	status int
	code   string
	msg    string
}

func (e *apiErr) Error() string { return e.code + ": " + e.msg }

func errf(status int, code, msg string) *apiErr { return &apiErr{status, code, msg} }

func (a *Agent) serveClient(method string, h func(*clientapi.Request) (any, *apiErr)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req clientapi.Request
		if err := clientapi.DecodeStrict(http.MaxBytesReader(w, r.Body, clientapi.MaxRequestBody), &req); err != nil {
			writeClientErr(w, errf(http.StatusBadRequest, clientapi.CodeBadRequest, "malformed request"))
			return
		}
		if err := req.CheckShape(method, model.ValidID); err != nil {
			writeClientErr(w, errf(http.StatusBadRequest, clientapi.CodeBadRequest, err.Error()))
			return
		}
		resp, e := h(&req)
		if e != nil {
			writeClientErr(w, e)
			return
		}
		writeJSON(w, resp)
	}
}

func writeClientErr(w http.ResponseWriter, e *apiErr) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	writeJSONBody(w, clientapi.Error{Code: e.code, Message: e.msg})
}

var errUnauthorized = errf(http.StatusUnauthorized, clientapi.CodeUnauthorized, "request not authorized")

// enroll binds a device key to a device through its invite token.
func (a *Agent) enroll(req *clientapi.Request) (any, *apiErr) {
	now := a.opt.Now()
	var dev *model.Device
	if rec, ok := a.rep.Get(model.KindDevice, req.DeviceID); ok {
		if e, err := model.Decode(rec); err == nil && e != nil {
			dev = e.(*model.Device)
		}
	}
	limitKey := "?"
	if dev != nil {
		limitKey = req.DeviceID
	}
	if !a.cs.fails.allowed(limitKey, now) {
		return nil, errf(http.StatusTooManyRequests, clientapi.CodeRateLimited, "too many failed attempts; try later")
	}
	fail := func(e *apiErr, why string) (any, *apiErr) {
		a.cs.fails.fail(limitKey, now)
		a.opt.Log.Info("enrollment rejected", "device", req.DeviceID, "reason", why)
		return nil, e
	}
	invalid := errf(http.StatusForbidden, clientapi.CodeInviteInvalid, "invite is not valid")
	if dev == nil || dev.Invite == nil {
		return fail(invalid, "no such device or no invite")
	}
	hash := model.InviteTokenHash(req.Token)
	if subtle.ConstantTimeCompare(hash, dev.Invite.TokenHash) != 1 {
		return fail(invalid, "wrong token")
	}
	// The token matched: from here on the caller holds the link.
	if !req.Verify(req.DeviceKey) {
		return fail(errUnauthorized, "bad signature")
	}
	if !req.Fresh(now) {
		return fail(errf(http.StatusUnauthorized, clientapi.CodeUnauthorized, "request time is off; check the device clock"), "stale request")
	}
	if !a.cs.nonces.add(req, now) {
		return fail(errUnauthorized, "replayed request")
	}

	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	if cur, ok := a.cs.enrolled[req.DeviceID]; ok {
		retry := bytes.Equal(cur.DeviceKey, req.DeviceKey) && bytes.Equal(cur.TokenHash, hash) &&
			now.Sub(cur.EnrolledAt) <= enrollRetryWindow
		if !retry {
			a.opt.Log.Info("enrollment rejected", "device", req.DeviceID, "reason", "invite already used")
			return nil, errf(http.StatusForbidden, clientapi.CodeInviteUsed, "invite has already been used")
		}
		// The same app again (lost response): same answer.
		return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, now), nil
	}
	if !now.Before(dev.Invite.ExpiresAt) {
		a.opt.Log.Info("enrollment rejected", "device", req.DeviceID, "reason", "invite expired")
		return nil, errf(http.StatusForbidden, clientapi.CodeInviteExpired, "invite has expired; ask for a new one")
	}
	e := store.Enrollment{DeviceID: req.DeviceID, DeviceKey: append([]byte{}, req.DeviceKey...),
		TokenHash: hash, EnrolledAt: now.UTC()}
	if err := a.opt.Store.AddEnrollment(e); err != nil {
		if errors.Is(err, store.ErrExists) {
			return nil, errf(http.StatusForbidden, clientapi.CodeInviteUsed, "invite has already been used")
		}
		a.opt.Log.Error("persist enrollment", "err", err)
		return nil, errf(http.StatusInternalServerError, clientapi.CodeInternal, "could not store the enrollment")
	}
	a.cs.enrolled[req.DeviceID] = e
	a.opt.Log.Info("device enrolled", "device", req.DeviceID)
	return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, now), nil
}

// authenticate checks a profile or status request: target node, enrolled
// device key, freshness and replay.
func (a *Agent) authenticate(req *clientapi.Request) *apiErr {
	if req.NodeID != a.id.NodeID() {
		return errf(http.StatusBadRequest, clientapi.CodeWrongNode, "request is for another node")
	}
	e, ok := a.enrollment(req.DeviceID)
	if !ok || !req.Verify(ed25519.PublicKey(e.DeviceKey)) {
		return errUnauthorized
	}
	now := a.opt.Now()
	if !req.Fresh(now) {
		return errf(http.StatusUnauthorized, clientapi.CodeUnauthorized, "request time is off; check the device clock")
	}
	if !a.cs.nonces.add(req, now) {
		return errUnauthorized
	}
	return nil
}

func (a *Agent) profile(req *clientapi.Request) (any, *apiErr) {
	if e := a.authenticate(req); e != nil {
		return nil, e
	}
	return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, a.opt.Now()), nil
}

func (a *Agent) clientStatus(req *clientapi.Request) (any, *apiErr) {
	if e := a.authenticate(req); e != nil {
		return nil, e
	}
	view, _ := model.NewView(a.rep)
	return clientapi.StatusResponse{DeviceID: req.DeviceID, Status: a.deviceStatus(view, req.DeviceID, a.opt.Now())}, nil
}

// deviceStatus maps the policy decision to the client API status.
func (a *Agent) deviceStatus(view *model.View, deviceID string, now time.Time) clientapi.Status {
	if _, ok := view.Devices[deviceID]; !ok {
		return clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceRevoked}
	}
	d := policy.Evaluate(view, a.usage, now)[deviceID]
	if d.Allowed {
		return clientapi.Status{State: clientapi.StateActive}
	}
	switch d.Reason {
	case policy.ReasonPaused:
		return clientapi.Status{State: clientapi.StatePaused, Reason: clientapi.ReasonClientPaused}
	case policy.ReasonRevoked:
		return clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonClientRevoked}
	case policy.ReasonExpired:
		return clientapi.Status{State: clientapi.StateExpired, Reason: clientapi.ReasonExpired}
	case policy.ReasonQuota:
		return clientapi.Status{State: clientapi.StateOverQuota, Reason: clientapi.ReasonQuota}
	case policy.ReasonDeviceLimit:
		return clientapi.Status{State: clientapi.StateBlocked, Reason: clientapi.ReasonDeviceLimit}
	case policy.ReasonNoPolicy:
		return clientapi.Status{State: clientapi.StateBlocked, Reason: clientapi.ReasonPolicyMissing}
	case policy.ReasonNoClient:
		return clientapi.Status{State: clientapi.StateBlocked, Reason: clientapi.ReasonClientMissing}
	}
	return clientapi.Status{State: clientapi.StateBlocked, Reason: clientapi.ReasonUnknown}
}

// buildProfile assembles the records the app needs and the node's
// observations for one device. Records go out raw, signatures intact.
func (a *Agent) buildProfile(deviceID, reqCluster string, nonce []byte, now time.Time) clientapi.Profile {
	view, _ := model.NewView(a.rep)
	dev := view.Devices[deviceID]
	var clientID, policyID string
	if dev != nil {
		clientID = dev.ClientID
		if c := view.Clients[clientID]; c != nil {
			policyID = c.PolicyID
		}
	}
	recs := []state.Record{}
	for _, r := range a.rep.Records() {
		switch {
		case r.Kind == state.KindAdmin, r.Kind == model.KindCluster, r.Kind == model.KindNode,
			r.Kind == model.KindDevice && r.ID == deviceID,
			r.Kind == model.KindClient && r.ID == clientID && clientID != "",
			r.Kind == model.KindPolicy && r.ID == policyID && policyID != "":
			recs = append(recs, r)
		}
	}
	period := model.Period(now)
	u := a.usage.Total(deviceID, period)
	p := clientapi.Profile{
		ClusterID: a.rep.ClusterID(),
		RootKey:   a.id.RootKey,
		NodeID:    a.id.NodeID(),
		DeviceID:  deviceID,
		Records:   recs,
		Usage:     clientapi.Usage{Period: period, DeviceUp: u.Up, DeviceDown: u.Down},
		Status:    a.deviceStatus(view, deviceID, now),
	}
	if clientID != "" {
		p.Usage.ClientUsed = policy.ClientUsage(view, a.usage, clientID, period)
	}
	if reqCluster != a.rep.ClusterID() {
		p.RootChange = clientapi.SignRootChange(a.id.NodeKey, a.id.NodeID(), a.id.RootKey, nonce)
	}
	return p
}

// failLimiter counts failures in fixed windows per key and in total.
type failLimiter struct {
	mu             sync.Mutex
	perKey, global int
	window         time.Duration
	start          time.Time
	total          int
	keys           map[string]int
}

func newFailLimiter(perKey, global int, window time.Duration) *failLimiter {
	return &failLimiter{perKey: perKey, global: global, window: window, keys: map[string]int{}}
}

func (l *failLimiter) roll(now time.Time) {
	if now.Sub(l.start) >= l.window || now.Before(l.start) {
		l.start, l.total, l.keys = now, 0, map[string]int{}
	}
}

func (l *failLimiter) allowed(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	return l.total < l.global && l.keys[key] < l.perKey
}

func (l *failLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	l.total++
	l.keys[key]++
}

// nonceCache remembers signed request nonces until the request's time
// leaves the accepted window, so a request is accepted at most once.
type nonceCache struct {
	mu  sync.Mutex
	m   map[string]time.Time
	max int
}

// add records the request's nonce; false means it was seen before or the
// cache is full.
func (c *nonceCache) add(req *clientapi.Request, now time.Time) bool {
	key := req.DeviceID + "/" + hex.EncodeToString(req.Nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.m[key]; seen {
		return false
	}
	if len(c.m) >= c.max {
		for k, exp := range c.m {
			if now.After(exp) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= c.max {
			return false
		}
	}
	c.m[key] = time.UnixMilli(req.Time).Add(clientapi.MaxClockSkew + time.Second)
	return true
}
