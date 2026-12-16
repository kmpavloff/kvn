package agent

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"time"

	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/state"
	"kvn/internal/store"
)

// Enrollment observations (docs/M3.md, 5.2-5.4): the node that accepts an
// enrollment signs an observation {node, device, device key, token hash,
// invite expiry, time} with its node key, keeps it and starts a round with
// every neighbour; neighbours keep it and pass it on in their rounds.
// Which enrollment of a device is in force, which keys are superseded and
// whether the invite was used twice is computed from the retained
// observations and the device record (state.ComputeEnrollment), not
// accumulated, so nodes holding the same observations answer the same.
//
// What a node retains of a device's observations is a pure function of
// every observation it was offered and the device's current invite
// (state.RetainEnrollments): bounded per device, and an observation it
// dropped is recognised as not needed when a neighbour offers it again.
//
// Rules of acceptance (the same on every node, like those of reports):
//   - an observation is taken only with the signature of its node, the key
//     from the node's live record or its tombstone (this node's own key for
//     its own; see reportKey); one of a node without a key here (unknown
//     yet, removed before M3.5 or as compromised) is skipped without a
//     refusal: the records exchange settles who is a node;
//   - one of a device this node has no record of (live or revoked) is
//     skipped: devices are bounded by the admin's records, and the round
//     that brings the record (records go first) brings it again;
//   - observations of a removed node whose tombstone carries its key are
//     exchanged as before (an app enrolled through it keeps working on
//     every node); those of a node removed before M3.5 (a tombstone
//     without a key) stay, dormant: they still count for the device's
//     enrollment, but they are neither passed on nor listed, and they
//     never displace an observation that is passed on;
//   - observations of a node removed as compromised are dropped.

const (
	// peerObsBudget bounds the observations of one message; the rest
	// follows next round.
	peerObsBudget = 512 << 10
)

func (a *Agent) obsEnabled() bool { return peerapi.HasFeature(a.peerFeat, peerapi.FeatureEnrollObs) }

// deviceInvite returns a device's current invite (nil: none, e.g. the
// device is revoked) and whether this node has a record of the device at
// all (live, revoked or in a format it cannot read).
func (a *Agent) deviceInvite(id string) (*state.InviteRef, bool) {
	rec, ok := a.rep.Get(model.KindDevice, id)
	if !ok {
		return nil, false
	}
	if rec.Deleted {
		return nil, true
	}
	e, err := model.Decode(rec)
	if err != nil || e == nil {
		return nil, true
	}
	d := e.(*model.Device)
	if d.Invite == nil {
		return nil, true
	}
	return &state.InviteRef{TokenHash: d.Invite.TokenHash, Expires: d.Invite.ExpiresAt.UnixMilli()}, true
}

// retainDevice returns what this node keeps of a device's observations
// obs. Exchangeable observations (of nodes with a key here) are retained
// among themselves; dormant ones (of removed nodes) only where they would
// be retained with the others too, and never at the cost of an
// exchangeable one. The caller holds enrollMu.
func (a *Agent) retainDevice(dev string, obs []state.EnrollObs) []state.EnrollObs {
	cur, known := a.deviceInvite(dev)
	if !known {
		return nil
	}
	var ex, dorm []state.EnrollObs
	for _, o := range obs {
		if a.compromised(o.NodeID) {
			continue
		}
		if a.reportKey(o.NodeID) != nil {
			ex = append(ex, o)
		} else {
			dorm = append(dorm, o)
		}
	}
	keep := state.RetainEnrollments(ex, cur)
	if len(dorm) > 0 {
		for _, o := range state.RetainEnrollments(append(slices.Clone(ex), dorm...), cur) {
			if a.reportKey(o.NodeID) == nil {
				keep = append(keep, o)
			}
		}
		state.SortEnrollments(keep)
	}
	return keep
}

// obsDiff returns the observations of next not held as they are in held
// (new, or another signature of the same content) and the IDs of held
// ones next lacks.
func obsDiff(held, next []state.EnrollObs) (add []state.EnrollObs, del []string) {
	have := map[string][]byte{}
	for _, o := range held {
		have[o.ID()] = o.Sig
	}
	keep := map[string]bool{}
	for _, o := range next {
		id := o.ID()
		keep[id] = true
		if sig, ok := have[id]; !ok || !bytes.Equal(sig, o.Sig) {
			add = append(add, o)
		}
	}
	for id := range have {
		if !keep[id] {
			del = append(del, id)
		}
	}
	slices.Sort(del)
	return add, del
}

func (a *Agent) holdsObs(dev, id string) bool {
	for _, o := range a.cs.obs[dev] {
		if o.ID() == id {
			return true
		}
	}
	return false
}

// loadObs reads the stored observations (re-verifying those of nodes with
// a key here; a dormant one was verified when it was stored), converts
// the M2 enrollment rows into this node's observations (once, after the
// schema 3 -> 4 migration) and applies the retention.
func (a *Agent) loadObs() error {
	stored, err := a.opt.Store.LoadEnrollObs()
	if err != nil {
		return err
	}
	byDev := map[string][]state.EnrollObs{}
	var bad []string
	for _, o := range stored {
		key := a.reportKey(o.NodeID)
		if !o.WellFormed() || key != nil && !o.Verify(key) {
			a.opt.Log.Warn("stored enrollment observation rejected", "node", o.NodeID, "device", o.DeviceID)
			bad = append(bad, o.ID())
			continue
		}
		byDev[o.DeviceID] = append(byDev[o.DeviceID], o)
	}
	rows, err := a.opt.Store.LoadEnrollments()
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		var conv []state.EnrollObs
		for _, e := range rows {
			conv = append(conv, a.convertEnrollment(e))
		}
		if err := a.opt.Store.ConvertEnrollments(conv); err != nil {
			return err
		}
		for _, o := range conv {
			byDev[o.DeviceID] = append(byDev[o.DeviceID], o)
		}
		a.opt.Log.Info("enrollments of this node turned into observations for the neighbours", "count", len(conv))
	}
	var del []string
	for _, dev := range slices.Sorted(maps.Keys(byDev)) {
		next := a.retainDevice(dev, byDev[dev])
		_, d := obsDiff(byDev[dev], next)
		del = append(del, d...)
		if len(next) > 0 {
			a.cs.obs[dev] = next
		}
	}
	if del = append(del, bad...); len(del) > 0 {
		return a.opt.Store.SaveEnrollObs(nil, del)
	}
	return nil
}

// convertEnrollment makes this node's observation of an M2 enrollment
// row. The invite expiry comes from the device record if the row used its
// current invite; otherwise (the device was reset since) it is unknown and
// 0, the lowest rank, which is right for a superseded enrollment.
func (a *Agent) convertEnrollment(e store.Enrollment) state.EnrollObs {
	o := state.EnrollObs{NodeID: a.id.NodeID(), DeviceID: e.DeviceID, DeviceKey: e.DeviceKey, TokenHash: e.TokenHash,
		EnrolledAt: max(e.EnrolledAt.UnixMilli(), 1)}
	if cur, _ := a.deviceInvite(e.DeviceID); cur != nil && bytes.Equal(cur.TokenHash, e.TokenHash) {
		o.InviteExpires = cur.Expires
	}
	o.Sign(a.id.NodeKey)
	return o
}

// enrollState computes a device's enrollment; replaced are its keys from
// the M2 replaced_keys table (a local supplement). The caller holds
// enrollMu.
func (a *Agent) enrollState(dev string) (st state.EnrollState, cur *state.InviteRef, replaced [][]byte) {
	cur, _ = a.deviceInvite(dev)
	return state.ComputeEnrollment(a.cs.obs[dev], cur), cur, a.cs.replaced[dev]
}

// addOwnObs keeps a new observation of this node's (a new enrollment): it
// is persisted before it counts. The caller holds enrollMu.
func (a *Agent) addOwnObs(o state.EnrollObs) error {
	held := a.cs.obs[o.DeviceID]
	next := a.retainDevice(o.DeviceID, append(slices.Clone(held), o))
	add, del := obsDiff(held, next)
	if err := a.opt.Store.SaveEnrollObs(add, del); err != nil {
		return err
	}
	a.cs.obs[o.DeviceID] = next
	return nil
}

// AcceptObs takes observations from a neighbour (docs/M3.md, 5.3): each
// signed by its node is offered to the retention of its device; it
// returns how many are now retained that were not, and those refused (bad
// shape or signature). Observations not needed (outside the bounds, of a
// node without a key here, of a device without a record) are neither.
func (a *Agent) AcceptObs(list []state.EnrollObs) (int, []peerapi.Rejection) {
	if len(list) == 0 || !a.obsEnabled() {
		return 0, nil
	}
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	var rejected []peerapi.Rejection
	byDev := map[string][]state.EnrollObs{}
	for _, o := range list {
		if !o.WellFormed() {
			rejected = append(rejected, peerapi.Rejection{Kind: "enroll_obs", ID: o.ID(), Error: state.ErrEnrollObsMalformed.Error()})
			continue
		}
		key := a.reportKey(o.NodeID)
		if key == nil {
			a.opt.Log.Debug("enrollment observation of an unknown node ignored", "node", o.NodeID)
			continue
		}
		if _, known := a.deviceInvite(o.DeviceID); !known {
			continue
		}
		id := o.ID()
		if a.holdsObs(o.DeviceID, id) {
			continue
		}
		if !o.Verify(key) {
			rejected = append(rejected, peerapi.Rejection{Kind: "enroll_obs", ID: id, Error: state.ErrEnrollObsSignature.Error()})
			continue
		}
		byDev[o.DeviceID] = append(byDev[o.DeviceID], o)
	}
	applied := 0
	var add []state.EnrollObs
	var del []string
	nexts := map[string][]state.EnrollObs{}
	for _, dev := range slices.Sorted(maps.Keys(byDev)) {
		held := a.cs.obs[dev]
		next := a.retainDevice(dev, append(slices.Clone(held), byDev[dev]...))
		ad, d := obsDiff(held, next)
		for _, o := range ad {
			if !a.holdsObs(dev, o.ID()) {
				applied++
			}
		}
		add, del = append(add, ad...), append(del, d...)
		nexts[dev] = next
	}
	if len(add)+len(del) == 0 {
		return 0, rejected
	}
	if err := a.opt.Store.SaveEnrollObs(add, del); err != nil {
		a.opt.Log.Error("persist enrollment observations", "err", err)
		return 0, append(rejected, peerapi.Rejection{Kind: "enroll_obs", Error: "persist: " + err.Error()})
	}
	for dev, next := range nexts {
		a.setObs(dev, next)
	}
	return applied, rejected
}

func (a *Agent) setObs(dev string, next []state.EnrollObs) {
	if len(next) == 0 {
		delete(a.cs.obs, dev)
		return
	}
	a.cs.obs[dev] = next
}

// pruneObs applies the retention again after the records changed: a reset
// moves a device to a new invite (the old one loses its place as the
// current one), a removed node's observations become dormant, a device
// record that went away takes its observations along.
func (a *Agent) pruneObs() {
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	var del []string
	nexts := map[string][]state.EnrollObs{}
	for dev, held := range a.cs.obs {
		next := a.retainDevice(dev, held)
		if _, d := obsDiff(held, next); len(d) > 0 {
			del = append(del, d...)
			nexts[dev] = next
		}
	}
	if len(del) == 0 {
		return
	}
	if err := a.opt.Store.SaveEnrollObs(nil, del); err != nil {
		a.opt.Log.Error("persist enrollment observations", "err", err)
		return
	}
	for dev, next := range nexts {
		a.setObs(dev, next)
	}
}

// exchangeableObs returns the held observations that are passed on (their
// node has a key here), sorted by ID.
func (a *Agent) exchangeableObs() []state.EnrollObs {
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	var out []state.EnrollObs
	for _, list := range a.cs.obs {
		for _, o := range list {
			if a.reportKey(o.NodeID) != nil {
				out = append(out, o)
			}
		}
	}
	slices.SortFunc(out, func(x, y state.EnrollObs) int { return strings.Compare(x.ID(), y.ID()) })
	return out
}

// obsDigest is the IDs of the observations passed on.
func (a *Agent) obsDigest() []string {
	var out []string
	for _, o := range a.exchangeableObs() {
		out = append(out, o.ID())
	}
	return out
}

// missingObs returns the observations passed on that d lacks, cut to the
// message budget, and whether some were left out.
func (a *Agent) missingObs(d []string) ([]state.EnrollObs, bool) {
	have := map[string]bool{}
	for _, id := range d {
		have[id] = true
	}
	var out []state.EnrollObs
	size := 0
	for _, o := range a.exchangeableObs() {
		if have[o.ID()] {
			continue
		}
		size += (len(o.DeviceKey)+len(o.TokenHash)+len(o.Sig))*4/3 + len(o.NodeID) + len(o.DeviceID) + 128
		if size > peerObsBudget && len(out) > 0 {
			return out, true
		}
		out = append(out, o)
	}
	return out, false
}

// Obs returns the held observations of a device (tests).
func (a *Agent) Obs(dev string) []state.EnrollObs {
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	return slices.Clone(a.cs.obs[dev])
}

// enrolledAt returns when the enrollment in force of a device was made
// (by its node's clock) if there is one, and whether its invite was used
// twice.
func (a *Agent) enrolledAt(dev string) (time.Time, bool, bool) {
	a.cs.enrollMu.Lock()
	defer a.cs.enrollMu.Unlock()
	st, _, _ := a.enrollState(dev)
	if st.InForce == nil {
		return time.Time{}, false, st.Conflict
	}
	return time.UnixMilli(st.InForce.EnrolledAt).UTC(), true, st.Conflict
}
