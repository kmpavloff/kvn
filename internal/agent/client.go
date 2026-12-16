package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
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
	// rejectLogWindow: rejected enrollments are logged at most once per
	// device ID (unknown IDs share one entry) per window, with a summary
	// of what was left out (docs/M2.md, 3.3).
	rejectLogWindow = 10 * time.Minute
	// noncesPerKey bounds the replay cache entries of one device key (and
	// of one device's enroll requests) within the replay window: a device
	// can exhaust only its own budget, never another device's.
	noncesPerKey = 256
	// maxNonces bounds the whole replay cache (memory); only requests with
	// a valid device signature add to it, so filling it takes about
	// maxNonces/noncesPerKey enrolled keys.
	maxNonces = 200_000
	// maxReplacedKeys is how many replaced keys of a device the node
	// remembers to tell an old installation why it lost access.
	maxReplacedKeys = 3
)

// clientState is the client API part of the agent.
type clientState struct {
	enrollMu sync.Mutex
	enrolled map[string]store.Enrollment
	// replaced holds, per device, keys of earlier installations (newest
	// first), replaced by a re-enrollment after a reset.
	replaced map[string][][]byte
	rejects  *rejectLog
	nonces   *nonceCache
}

func (a *Agent) loadEnrollments() error {
	es, err := a.opt.Store.LoadEnrollments()
	if err != nil {
		return err
	}
	replaced, err := a.opt.Store.ReplacedKeys()
	if err != nil {
		return err
	}
	a.cs = clientState{
		enrolled: map[string]store.Enrollment{},
		replaced: replaced,
		rejects:  &rejectLog{window: rejectLogWindow, keys: map[string]int{}},
		nonces:   newNonceCache(noncesPerKey, maxNonces),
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

// inviteDevice returns the live device record of id, if any.
func (a *Agent) inviteDevice(id string) *model.Device {
	rec, ok := a.rep.Get(model.KindDevice, id)
	if !ok {
		return nil
	}
	e, err := model.Decode(rec)
	if err != nil || e == nil {
		return nil
	}
	return e.(*model.Device)
}

// superseded reports whether enrollment e no longer gives access: the
// device was reset, i.e. its record carries a newer invite than the one
// e used. A revoked device is not superseded (its status says revoked).
func superseded(dev *model.Device, e store.Enrollment) bool {
	return dev != nil && dev.Invite != nil && !bytes.Equal(e.TokenHash, dev.Invite.TokenHash)
}

// currentEnrollment returns a device's enrollment if it still gives
// access (not superseded by a reset).
func (a *Agent) currentEnrollment(deviceID string) (store.Enrollment, bool) {
	e, ok := a.enrollment(deviceID)
	if !ok || superseded(a.inviteDevice(deviceID), e) {
		return store.Enrollment{}, false
	}
	return e, true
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

// noInvite is compared against when the device has no invite, so a
// rejection costs the same either way.
var noInvite = make([]byte, 32)

// enroll binds a device key to a device through its invite token.
//
// Denial of service (docs/M2.md, 3.3): everyone with any link holds the
// enrollment user, so failures of others must never block a valid token.
// A wrong token is rejected after a map lookup and one SHA-256, with no
// state kept and no limit; nothing is ever refused because of earlier
// failures. Only a request with the device's valid token reaches the
// signature check, the replay cache and the database.
func (a *Agent) enroll(req *clientapi.Request) (any, *apiErr) {
	now := a.opt.Now()
	dev := a.inviteDevice(req.DeviceID)
	want := noInvite
	if dev != nil && dev.Invite != nil {
		want = dev.Invite.TokenHash
	}
	hash := model.InviteTokenHash(req.Token)
	match := subtle.ConstantTimeCompare(hash, want) == 1 && dev != nil && dev.Invite != nil
	logKey := "?"
	if dev != nil {
		logKey = req.DeviceID
	}
	reject := func(e *apiErr, why string) (any, *apiErr) {
		a.cs.rejects.note(a.opt.Log, logKey, req.DeviceID, why, now)
		return nil, e
	}
	if !match {
		return reject(errf(http.StatusForbidden, clientapi.CodeInviteInvalid, "invite is not valid"), "no such device, no invite or wrong token")
	}
	// The token matched: from here on the caller holds the link.
	if !req.Verify(req.DeviceKey) {
		return reject(errUnauthorized, "bad signature")
	}
	if !req.Fresh(now) {
		return reject(errf(http.StatusUnauthorized, clientapi.CodeUnauthorized, "request time is off; check the device clock"), "stale request")
	}
	switch a.cs.nonces.add(req.DeviceID+"/enroll", req.Nonce, req.Time, now) {
	case nonceReplay:
		return reject(errUnauthorized, "replayed request")
	case nonceFull:
		return reject(errRateLimited, "too many requests")
	}

	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	cur, enrolled := a.cs.enrolled[req.DeviceID]
	if enrolled && bytes.Equal(cur.TokenHash, hash) {
		retry := bytes.Equal(cur.DeviceKey, req.DeviceKey) && now.Sub(cur.EnrolledAt) <= enrollRetryWindow
		if !retry {
			return reject(errf(http.StatusForbidden, clientapi.CodeInviteUsed, "invite has already been used"), "invite already used")
		}
		// The same app again (lost response): same answer.
		return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, now), nil
	}
	if !now.Before(dev.Invite.ExpiresAt) {
		return reject(errf(http.StatusForbidden, clientapi.CodeInviteExpired, "invite has expired; ask for a new one"), "invite expired")
	}
	e := store.Enrollment{DeviceID: req.DeviceID, DeviceKey: append([]byte{}, req.DeviceKey...),
		TokenHash: hash, EnrolledAt: now.UTC()}
	var err error
	if enrolled {
		// The device was reset (a new invite for an enrolled device): the
		// new installation takes over, the old key is remembered.
		err = a.opt.Store.ReplaceEnrollment(cur, e, maxReplacedKeys)
	} else {
		err = a.opt.Store.AddEnrollment(e)
	}
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return nil, errf(http.StatusForbidden, clientapi.CodeInviteUsed, "invite has already been used")
		}
		a.opt.Log.Error("persist enrollment", "err", err)
		return nil, errf(http.StatusInternalServerError, clientapi.CodeInternal, "could not store the enrollment")
	}
	a.cs.enrolled[req.DeviceID] = e
	if enrolled {
		keys := [][]byte{}
		if !bytes.Equal(cur.DeviceKey, e.DeviceKey) {
			keys = append(keys, cur.DeviceKey)
		}
		for _, k := range a.cs.replaced[req.DeviceID] {
			if !bytes.Equal(k, e.DeviceKey) && !bytes.Equal(k, cur.DeviceKey) && len(keys) < maxReplacedKeys {
				keys = append(keys, k)
			}
		}
		a.cs.replaced[req.DeviceID] = keys
		a.opt.Log.Info("device enrolled again after a reset; the previous installation lost access", "device", req.DeviceID)
	} else {
		a.opt.Log.Info("device enrolled", "device", req.DeviceID)
	}
	return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, now), nil
}

var errRateLimited = errf(http.StatusTooManyRequests, clientapi.CodeRateLimited, "too many requests; try later")

// authenticate checks a profile or status request: target node, a device
// key the node knows, freshness and replay. reset is set when the key no
// longer gives access because the admin reset the device: it is the
// enrolled key of a superseded enrollment or a replaced key.
func (a *Agent) authenticate(req *clientapi.Request) (reset bool, _ *apiErr) {
	if req.NodeID != a.id.NodeID() {
		return false, errf(http.StatusBadRequest, clientapi.CodeWrongNode, "request is for another node")
	}
	a.cs.enrollMu.Lock()
	e, ok := a.cs.enrolled[req.DeviceID]
	replaced := a.cs.replaced[req.DeviceID]
	a.cs.enrollMu.Unlock()
	var key []byte
	switch {
	case !ok:
		return false, errUnauthorized
	case req.Verify(ed25519.PublicKey(e.DeviceKey)):
		key = e.DeviceKey
		reset = superseded(a.inviteDevice(req.DeviceID), e)
	default:
		for _, k := range replaced {
			if req.Verify(ed25519.PublicKey(k)) {
				key, reset = k, true
				break
			}
		}
		if key == nil {
			return false, errUnauthorized
		}
	}
	now := a.opt.Now()
	if !req.Fresh(now) {
		return false, errf(http.StatusUnauthorized, clientapi.CodeUnauthorized, "request time is off; check the device clock")
	}
	switch a.cs.nonces.add(req.DeviceID+"/"+hex.EncodeToString(key), req.Nonce, req.Time, now) {
	case nonceReplay:
		return false, errUnauthorized
	case nonceFull:
		return false, errRateLimited
	}
	return reset, nil
}

func (a *Agent) profile(req *clientapi.Request) (any, *apiErr) {
	reset, e := a.authenticate(req)
	if e != nil {
		return nil, e
	}
	if reset {
		// The records would carry the device's new credentials.
		return nil, errf(http.StatusForbidden, clientapi.CodeDeviceReset, "access moved to another installation of the app")
	}
	return a.buildProfile(req.DeviceID, req.ClusterID, req.Nonce, a.opt.Now()), nil
}

func (a *Agent) clientStatus(req *clientapi.Request) (any, *apiErr) {
	reset, e := a.authenticate(req)
	if e != nil {
		return nil, e
	}
	view, _ := model.NewView(a.rep)
	st := a.deviceStatus(view, req.DeviceID, a.opt.Now())
	if reset && view.Devices[req.DeviceID] != nil {
		st = clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}
	}
	return clientapi.StatusResponse{DeviceID: req.DeviceID, Status: st}, nil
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

// rejectLog keeps the log of rejected enrollments bounded: per window, the
// first rejection of each device ID (unknown IDs share the key "?") is
// logged, later ones only counted; the first rejection after the window
// logs how many were left out. Keys are device IDs that have a record, so
// the map is bounded by the admin's devices.
type rejectLog struct {
	mu         sync.Mutex
	window     time.Duration
	start      time.Time
	keys       map[string]int
	suppressed int
}

func (l *rejectLog) note(log *slog.Logger, key, deviceID, why string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window || now.Before(l.start) {
		if l.suppressed > 0 {
			log.Info("enrollment rejections not logged individually", "count", l.suppressed, "since", l.start.UTC().Format(time.RFC3339))
		}
		l.start, l.keys, l.suppressed = now, map[string]int{}, 0
	}
	l.keys[key]++
	if l.keys[key] > 1 {
		l.suppressed++
		return
	}
	if key == "?" {
		// An unknown ID is whatever the caller sent: not logged.
		log.Info("enrollment rejected", "device", "(unknown)", "reason", why)
		return
	}
	log.Info("enrollment rejected", "device", deviceID, "reason", why)
}

type nonceResult int

const (
	nonceOK nonceResult = iota
	nonceReplay
	nonceFull
)

// nonceCache remembers signed request nonces until the request's time
// leaves the accepted window, so a request is accepted at most once. Each
// key (a device key, or a device's enroll requests) has its own budget of
// entries, so one device cannot crowd out another.
type nonceCache struct {
	mu       sync.Mutex
	perKey   int
	max      int
	total    int
	m        map[string]map[[clientapi.NonceSize]byte]time.Time
	lastPass time.Time
}

func newNonceCache(perKey, max int) *nonceCache {
	return &nonceCache{perKey: perKey, max: max, m: map[string]map[[clientapi.NonceSize]byte]time.Time{}}
}

// prune drops the expired entries of one key.
func (c *nonceCache) prune(key string, now time.Time) {
	b := c.m[key]
	for n, exp := range b {
		if now.After(exp) {
			delete(b, n)
			c.total--
		}
	}
	if len(b) == 0 {
		delete(c.m, key)
	}
}

// add records a request's nonce under key; reqTime is the request's signed
// time (Unix ms). The caller has checked the nonce length (16 bytes, both
// for client and peer requests) and that the time is fresh.
func (c *nonceCache) add(key string, nonce []byte, reqTime int64, now time.Time) nonceResult {
	var n [clientapi.NonceSize]byte
	copy(n[:], nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.m[key][n]; seen {
		return nonceReplay
	}
	// Now and then (and when full) drop every expired entry, so keys that
	// went quiet do not hold memory.
	since := now.Sub(c.lastPass)
	if since > clientapi.MaxClockSkew || since < 0 || c.total >= c.max && since >= time.Second {
		for k := range c.m {
			c.prune(k, now)
		}
		c.lastPass = now
	}
	if len(c.m[key]) >= c.perKey {
		c.prune(key, now)
	}
	if len(c.m[key]) >= c.perKey || c.total >= c.max {
		return nonceFull
	}
	if c.m[key] == nil {
		c.m[key] = map[[clientapi.NonceSize]byte]time.Time{}
	}
	c.m[key][n] = time.UnixMilli(reqTime).Add(clientapi.MaxClockSkew + time.Second)
	c.total++
	return nonceOK
}
