package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/policy"
	"kvn/internal/state"
)

// Node reports (docs/M3.md, 4.2): each node signs its own counters,
// health and versions with its node key; neighbours keep the latest report
// of every node (greatest seq) and pass it on in the rounds. The counters
// of other nodes' reports merge into the usage set by maximum, so the
// policy, the profile and the status see a client's traffic on every node.
//
// Rules:
//   - a report about node X is accepted only with X's signature, the key
//     from X's live node record or, once X is removed, from its tombstone
//     (docs/M3.md, 7.3): a removed node's traffic this month keeps
//     counting and its reports keep travelling. A node removed as
//     compromised has no key in its tombstone: its report and its
//     counters are dropped and nothing of it is taken again. A tombstone
//     without a payload (removed before M3.5) has no key either: the
//     counters already merged stay, its held report is kept but not
//     passed on, and no new one is taken;
//   - a node never takes its own counters from a report, not even from
//     its own report coming back (it only raises its seq floor);
//   - a node makes a new report at the start of each of its rounds and
//     when it answers a sync, if its counters changed since the last one or
//     that one is older than a round; and at once, with a round with every
//     neighbour, when by its own counters a client has just crossed its
//     quota.

const (
	// peerReportBudget bounds the reports of one message (with the
	// records' budget well under peerapi.MaxBody); the rest follows next
	// round.
	peerReportBudget = 512 << 10
)

// reportState is the node's own report and the acceptance of reports.
type reportState struct {
	// mu serializes making the own report and accepting reports, with
	// their persistence.
	mu sync.Mutex
	// made is when the own report was made (local monotonic clock; zero:
	// make a new one), usage its counters.
	made  time.Time
	usage []byte
	// force: make a new report at the next opportunity.
	force atomic.Bool
}

func (a *Agent) reportsEnabled() bool { return peerapi.HasFeature(a.peerFeat, peerapi.FeatureReports) }

// Reports returns the held node reports.
func (a *Agent) Reports() *state.ReportSet { return a.reports }

// loadReports reads the stored reports. A stored report that fails its
// node's current key is dropped; reports of nodes without a key now
// (removed before M3.5) are kept, dormant; those of compromised nodes go
// with purgeCompromised.
func (a *Agent) loadReports() error {
	reps, err := a.opt.Store.LoadReports()
	if err != nil {
		return err
	}
	for _, r := range reps {
		if key := a.reportKey(r.NodeID); key != nil && state.CheckReport(r, key) != nil {
			a.opt.Log.Warn("stored node report rejected", "node", r.NodeID)
			continue
		}
		a.reports.Put(r)
	}
	return nil
}

// reportKey is the key reports and enrollment observations of node must
// be signed with: this node's own, the key of the node's live record, or
// the key its tombstone carries (removed, docs/M3.md 7.3); nil if there is
// none (unknown, removed before M3.5, or removed as compromised).
func (a *Agent) reportKey(node string) ed25519.PublicKey {
	if node == a.id.NodeID() {
		return a.id.NodeKey.Public().(ed25519.PublicKey)
	}
	if k := a.nodeKey(node); k != nil {
		return k
	}
	if t := a.nodeTombstone(node); t != nil && t.NodeKey != nil {
		return ed25519.PublicKey(t.NodeKey)
	}
	return nil
}

// nodeTombstone returns the readable tombstone of node, or nil (live,
// unknown, or a tombstone without a payload).
func (a *Agent) nodeTombstone(node string) *model.NodeTombstone {
	rec, ok := a.rep.Get(model.KindNode, node)
	if !ok || !rec.Deleted {
		return nil
	}
	t, _ := model.DecodeNodeTombstone(rec)
	return t
}

// compromised reports whether node was removed as compromised: what it
// signed is dropped and refused. Never this node itself.
func (a *Agent) compromised(node string) bool {
	if node == a.id.NodeID() {
		return false
	}
	t := a.nodeTombstone(node)
	return t != nil && t.Compromised
}

// purgeCompromised drops the counters and the report of every node removed
// as compromised (its enrollment observations go with the retention,
// pruneObs). It runs after the records change and on start; with nothing
// to drop it does nothing.
func (a *Agent) purgeCompromised() {
	view, _ := model.NewView(a.rep)
	if len(view.CompromisedNodes) == 0 {
		return
	}
	a.rs.mu.Lock()
	defer a.rs.mu.Unlock()
	dropped := false
	for node := range view.CompromisedNodes {
		if node == a.id.NodeID() {
			continue
		}
		_, held := a.reports.Get(node)
		if !held && !a.usage.HasNode(node) {
			continue
		}
		if err := a.opt.Store.DropNode(node); err != nil {
			a.opt.Log.Error("drop the data of a compromised node", "node", node, "err", err)
			continue
		}
		a.reports.Delete(node)
		a.usage.DropNode(node)
		dropped = true
		a.opt.Log.Info("counters and report of a node removed as compromised dropped", "node", node)
	}
	if dropped {
		a.trigger() // re-evaluate the policies without its counters
	}
}

// exchangeable: reports about node are passed on and listed (it has a
// key now).
func (a *Agent) exchangeable(node string) bool { return a.reportKey(node) != nil }

func (a *Agent) reportDigest() state.ReportDigest { return a.reports.Digest(a.exchangeable) }

func (a *Agent) missingReports(d state.ReportDigest) ([]state.NodeReport, bool) {
	return fitReports(a.reports.Missing(d, a.exchangeable))
}

// fitReports returns the longest prefix of reps that fits the message
// budget (at least one report) and whether reports were left out.
func fitReports(reps []state.NodeReport) ([]state.NodeReport, bool) {
	size := 0
	for i, r := range reps {
		size += (len(r.Payload)+len(r.Sig))*4/3 + len(r.NodeID) + 64
		if size > peerReportBudget && i > 0 {
			return reps[:i], true
		}
	}
	return reps, false
}

// ownUsage returns this node's counters of the current and the previous
// month, sorted.
func (a *Agent) ownUsage(now time.Time) []state.ReportUsage {
	self := a.id.NodeID()
	cur := model.Period(now)
	y, m, _ := now.UTC().Date()
	prev := model.Period(time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0))
	out := []state.ReportUsage{}
	for k, u := range a.usage.Snapshot() {
		if k.Node == self && (k.Period == cur || k.Period == prev) {
			out = append(out, state.ReportUsage{Device: k.Device, Period: k.Period, Up: u.Up, Down: u.Down})
		}
	}
	slices.SortFunc(out, func(x, y state.ReportUsage) int {
		if c := strings.Compare(x.Period, y.Period); c != 0 {
			return c
		}
		return strings.Compare(x.Device, y.Device)
	})
	return out
}

// reportRefresh is the age at which the own report is made anew even
// though the counters did not change: about a round.
func (a *Agent) reportRefresh() time.Duration {
	return max(a.opt.PeerInterval-a.opt.PeerJitter, a.opt.PeerInterval/2)
}

// ownReport returns the node's current report, making a new one if the
// counters changed since the last, it is older than a round, or a new one
// was asked for.
func (a *Agent) ownReport() state.NodeReport {
	a.rs.mu.Lock()
	defer a.rs.mu.Unlock()
	self := a.id.NodeID()
	now := a.opt.Now()
	usage := a.ownUsage(now)
	ub, _ := json.Marshal(usage)
	cur, have := a.reports.Get(self)
	force := a.rs.force.Swap(false)
	if have && !force && !a.rs.made.IsZero() && time.Since(a.rs.made) < a.reportRefresh() && bytes.Equal(ub, a.rs.usage) {
		return cur
	}
	h := readHealth()
	// The state as of the last reconcile: a report may be made while
	// answering a neighbour and must not wait for an xray restart.
	rt := a.runtime.Load()
	if rt == nil {
		rt = &runtimeSnap{}
	}
	p := agentapi.ReportPayload{
		Time:  now.UTC(),
		Usage: usage,
		Health: agentapi.ReportHealth{CPUPercent: h.CPUPercent, MemTotal: h.MemTotal, MemUsed: h.MemUsed,
			DiskTotal: h.DiskTotal, DiskUsed: h.DiskUsed, UptimeSec: h.UptimeSec, Load1: h.Load1,
			XrayRunning: rt.xrayUp, XrayUsers: rt.users, LastPoll: rt.lastPoll, LastError: rt.lastErr},
		AgentVersion: a.opt.AgentVersion,
		XrayVersion:  rt.xrayVersion,
		Features:     a.agentFeatures(),
		Peers:        a.PeerStatus(),
	}
	payload, err := json.Marshal(p)
	if err != nil {
		a.opt.Log.Error("node report", "err", err)
		return cur
	}
	if len(payload) > state.MaxReportPayload {
		a.opt.Log.Error("node report too large; neighbours will refuse it", "bytes", len(payload))
	}
	seq := now.UnixMilli()
	if have && seq <= cur.Seq {
		seq = cur.Seq + 1 // the clock went back
	}
	r := state.NodeReport{NodeID: self, Seq: seq, Payload: payload}
	r.Sign(a.id.NodeKey)
	a.reports.Put(r)
	if err := a.opt.Store.SaveReports([]state.NodeReport{r}, nil); err != nil {
		a.opt.Log.Error("persist node report", "err", err)
	}
	a.rs.made, a.rs.usage = time.Now(), ub
	return r
}

// AcceptReports takes reports from a neighbour: each one superseding the
// held report of its node and signed by that node is kept and its counters
// merged (never this node's own). A report of a node without a key here
// (unknown yet, removed before M3.5 or as compromised) is ignored: the
// records exchange settles who is a node. It returns how many were kept and those refused.
func (a *Agent) AcceptReports(reps []state.NodeReport) (int, []peerapi.Rejection) {
	if len(reps) == 0 || !a.reportsEnabled() {
		return 0, nil
	}
	a.rs.mu.Lock()
	defer a.rs.mu.Unlock()
	self := a.id.NodeID()
	var kept []state.NodeReport
	var rejected []peerapi.Rejection
	changed := map[state.UsageKey]state.Usage{}
	for _, r := range reps {
		key := a.reportKey(r.NodeID)
		if key == nil {
			a.opt.Log.Debug("report of an unknown node ignored", "node", r.NodeID)
			continue
		}
		if !a.reports.Newer(r) {
			continue
		}
		if err := state.CheckReport(r, key); err != nil {
			rejected = append(rejected, peerapi.Rejection{Kind: "report", ID: r.NodeID, Error: err.Error()})
			continue
		}
		a.reports.Put(r)
		kept = append(kept, r)
		if r.NodeID == self {
			// An earlier report of this node (a restored database): only
			// its seq counts; the next own report is made anew above it.
			a.rs.made = time.Time{}
			continue
		}
		counters, _ := state.ReportCounters(r)
		for k, u := range counters {
			if v, ok := a.usage.Merge(k, u); ok {
				changed[k] = v
			}
		}
	}
	if len(kept) > 0 {
		if err := a.opt.Store.SaveReports(kept, changed); err != nil {
			a.opt.Log.Error("persist node reports", "err", err)
		}
	}
	if len(changed) > 0 {
		a.trigger() // re-evaluate the policies with the new totals
	}
	return len(kept), rejected
}

// quotaCrossed reports whether a device that was allowed is now over its
// client's quota.
func quotaCrossed(prev, cur map[string]policy.Decision) bool {
	for id, d := range cur {
		if p, ok := prev[id]; ok && p.Allowed && d.Reason == policy.ReasonQuota {
			return true
		}
	}
	return false
}
