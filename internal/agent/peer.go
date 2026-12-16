package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/peerapi"
	"kvn/internal/state"
)

// Node-to-node exchange (docs/M3.md, 3; wire format in package peerapi).
//
// Every node runs a round with every neighbour every PeerInterval (±
// PeerJitter): it sends its digest, applies what the neighbour returns and
// pushes what the neighbour lacks. Records the admin delivers (POST
// /v1/records) start a round with every neighbour at once, after the
// reconcile they cause (which may restart xray with a new neighbour's
// outbound); records received from a neighbour are not passed on at once:
// in a full mesh every node gets them from the sender, and the next round
// covers the rest.
//
// Records from neighbours are trusted only through their admin signatures
// and the replica's trust rules, exactly like records from the admin. Two
// rules differ from the admin path (3.5): there is no device limit check
// at reception (the limit applies deterministically at evaluation), and a
// validly signed record this agent cannot decode is stored, not rejected,
// so a record of a newer format does not bounce between agents of
// different versions forever.

const (
	// peerNoncesPerKey bounds the replay cache entries of one neighbour:
	// two calls per round every 30 s plus the admin's fan-outs stay far
	// below it within the 10-minute window.
	peerNoncesPerKey = 512
	maxPeerNonces    = 8192
	// peerRecordBudget bounds the records of one sync answer or push, so
	// a message stays under peerapi.MaxBody; the rest follows next round.
	peerRecordBudget = 3 << 20
)

type neighbour struct{ id, name string }

// peerLink is the exchange with one neighbour. Guarded by peerState.mu.
type peerLink struct {
	next    time.Time // next round (zero: now)
	running bool
	pending bool // a round was asked for while one was running
	failing bool // the last round failed (log on changes only)
	st      agentapi.PeerStatus
}

type peerState struct {
	mu    sync.Mutex
	links map[string]*peerLink
	// feats is what each neighbour last announced (in its sync answer or
	// request): sections of later steps go only to those that did.
	feats  map[string][]string
	nonces *nonceCache
	kick   chan struct{}
	// fanout is set when records from the admin changed the replica; the
	// run loop then starts a round with every neighbour after reconciling.
	fanout atomic.Bool
}

func newPeerState() peerState {
	return peerState{links: map[string]*peerLink{}, feats: map[string][]string{}, nonces: newNonceCache(peerNoncesPerKey, maxPeerNonces),
		kick: make(chan struct{}, 1)}
}

// neighbourIDs are the nodes this node exchanges with: every other live
// node with VLESS settings, while the cluster has a peering record and
// this node a live node record of its own.
func neighbourIDs(view *model.View, self string) []string {
	if view.Peering == nil || view.Nodes[self] == nil {
		return nil
	}
	var out []string
	for _, id := range slices.Sorted(maps.Keys(view.Nodes)) {
		if id != self && view.Nodes[id].VLESS != nil {
			out = append(out, id)
		}
	}
	return out
}

func (a *Agent) neighbours() []neighbour {
	view, _ := model.NewView(a.rep)
	var out []neighbour
	for _, id := range neighbourIDs(view, a.id.NodeID()) {
		out = append(out, neighbour{id: id, name: view.Nodes[id].Name})
	}
	return out
}

// PeerStatus reports the exchange with each current neighbour.
func (a *Agent) PeerStatus() []agentapi.PeerStatus {
	nbs := a.neighbours()
	a.ps.mu.Lock()
	defer a.ps.mu.Unlock()
	out := []agentapi.PeerStatus{}
	for _, nb := range nbs {
		st := agentapi.PeerStatus{NodeID: nb.id}
		if l := a.ps.links[nb.id]; l != nil {
			st = l.st
		}
		st.Name = nb.name
		out = append(out, st)
	}
	return out
}

func (a *Agent) setNeighbourFeatures(node string, f []string) {
	a.ps.mu.Lock()
	a.ps.feats[node] = slices.Clone(f)
	a.ps.mu.Unlock()
}

func (a *Agent) neighbourHas(node, f string) bool {
	a.ps.mu.Lock()
	defer a.ps.mu.Unlock()
	return peerapi.HasFeature(a.ps.feats[node], f)
}

// kickPeers asks for a round with every neighbour now.
func (a *Agent) kickPeers() {
	select {
	case a.ps.kick <- struct{}{}:
	default:
	}
}

// runPeers runs the rounds until ctx is done.
func (a *Agent) runPeers(ctx context.Context) {
	tick := min(time.Second, a.opt.PeerInterval/4)
	t := time.NewTicker(tick)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		a.schedulePeers(ctx, &wg)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.ps.kick:
			a.ps.mu.Lock()
			for _, l := range a.ps.links {
				if l.running {
					l.pending = true
				} else {
					l.next = time.Time{}
				}
			}
			a.ps.mu.Unlock()
		}
	}
}

// schedulePeers starts the rounds that are due, adds new neighbours (a
// round right away) and forgets removed ones.
func (a *Agent) schedulePeers(ctx context.Context, wg *sync.WaitGroup) {
	nbs := a.neighbours()
	now := time.Now()
	a.ps.mu.Lock()
	defer a.ps.mu.Unlock()
	cur := map[string]bool{}
	for _, nb := range nbs {
		cur[nb.id] = true
		l := a.ps.links[nb.id]
		if l == nil {
			l = &peerLink{st: agentapi.PeerStatus{NodeID: nb.id}}
			a.ps.links[nb.id] = l
		}
		l.st.Name = nb.name
		if l.running || now.Before(l.next) {
			continue
		}
		l.running = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.runRound(ctx, l, nb)
		}()
	}
	for id, l := range a.ps.links {
		if !cur[id] && !l.running {
			delete(a.ps.links, id)
			delete(a.ps.feats, id)
		}
	}
}

func (a *Agent) peerDelay() time.Duration {
	d := a.opt.PeerInterval
	if j := a.opt.PeerJitter; j > 0 {
		d += time.Duration(rand.Int64N(int64(2*j))) - j
	}
	return d
}

func (a *Agent) runRound(ctx context.Context, l *peerLink, nb neighbour) {
	inSync, err := a.PeerRound(ctx, nb.id)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	a.ps.mu.Lock()
	defer a.ps.mu.Unlock()
	l.running = false
	l.next = time.Now().Add(a.peerDelay())
	if l.pending {
		l.pending, l.next = false, time.Time{}
	}
	if err != nil {
		l.st.Error = peerErrorText(err)
		l.st.InSync = false
		if !l.failing && ctx.Err() == nil {
			a.opt.Log.Info("exchange with neighbour failed", "peer", nb.name, "node", nb.id, "err", l.st.Error)
		}
		l.failing = true
		return
	}
	if l.failing {
		a.opt.Log.Info("exchange with neighbour works again", "peer", nb.name, "node", nb.id)
	}
	l.failing = false
	l.st.Error = ""
	l.st.LastSync = a.opt.Now().UTC()
	l.st.InSync = inSync
}

func peerErrorText(err error) string {
	var pe *peerapi.Error
	if errors.As(err, &pe) {
		return pe.Error()
	}
	return "unreachable: " + err.Error()
}

// PeerRound runs one round with a neighbour: sync, apply, push. inSync
// reports that both nodes hold the same records afterwards (nothing was
// rejected or left for the next round either way). Node reports and
// enrollment observations travel in the same messages to a neighbour that
// announced them. Run calls it on its schedule; tests call it directly.
func (a *Agent) PeerRound(ctx context.Context, nodeID string) (inSync bool, err error) {
	if a.opt.PeerTransport == nil {
		return false, errors.New("no transport to neighbours")
	}
	reports, obs := a.reportsEnabled(), a.obsEnabled()
	req := peerapi.SyncRequest{Features: a.peerFeat, Digest: a.rep.Digest(), Introduce: a.introduction()}
	if reports {
		a.ownReport()
		if a.neighbourHas(nodeID, peerapi.FeatureReports) {
			req.ReportDigest = a.reportDigest()
		}
	}
	if obs && a.neighbourHas(nodeID, peerapi.FeatureEnrollObs) {
		req.ObsDigest = a.obsDigest()
	}
	var sr peerapi.SyncResponse
	if err := a.peerCall(ctx, nodeID, peerapi.MethodSync, peerapi.PathSync, req, &sr); err != nil {
		return false, err
	}
	a.setNeighbourFeatures(nodeID, sr.Features)
	got := a.ApplyFromPeer(sr.Missing)
	if rec, ok := a.rep.Get(model.KindNode, a.id.NodeID()); ok && rec.Deleted {
		// This node was removed (the neighbour dismissed it, or the
		// tombstone came with the records): nothing to push, no more
		// rounds (it has no neighbours now).
		return false, errRemoved
	}
	var gotReports, gotObs int
	var rejReports, rejObs []peerapi.Rejection
	var pushReports []state.NodeReport
	var pushObs []state.EnrollObs
	var moreReports, moreObs bool
	if reports && peerapi.HasFeature(sr.Features, peerapi.FeatureReports) {
		// After the records: a report of a node this round introduced
		// verifies now.
		gotReports, rejReports = a.AcceptReports(sr.Reports)
		pushReports, moreReports = a.missingReports(sr.ReportDigest)
	}
	if obs && peerapi.HasFeature(sr.Features, peerapi.FeatureEnrollObs) {
		// After the records too: the device record and the author's node
		// record of an observation may come in this round.
		gotObs, rejObs = a.AcceptObs(sr.Obs)
		pushObs, moreObs = a.missingObs(sr.ObsDigest)
	}
	push, more := fitRecords(a.rep.Missing(sr.Digest))
	var pr peerapi.PushResponse
	if len(push) > 0 || len(pushReports) > 0 || len(pushObs) > 0 {
		if err := a.peerCall(ctx, nodeID, peerapi.MethodPush, peerapi.PathPush,
			peerapi.PushRequest{Records: push, Reports: pushReports, Obs: pushObs}, &pr); err != nil {
			return false, err
		}
	}
	name := nodeID
	if view, _ := model.NewView(a.rep); view.Nodes[nodeID] != nil {
		name = view.Nodes[nodeID].Name
	}
	if got.Applied > 0 || pr.Applied > 0 {
		a.opt.Log.Info("records exchanged with neighbour", "peer", name, "node", nodeID,
			"received", got.Applied, "sent", pr.Applied)
	}
	if gotReports > 0 || pr.ReportsApplied > 0 {
		a.opt.Log.Debug("node reports exchanged with neighbour", "peer", name, "node", nodeID,
			"received", gotReports, "sent", pr.ReportsApplied)
	}
	if gotObs > 0 || pr.ObsApplied > 0 {
		a.opt.Log.Info("enrollment observations exchanged with neighbour", "peer", name, "node", nodeID,
			"received", gotObs, "sent", pr.ObsApplied)
	}
	if n := len(got.Rejected) + len(pr.Rejected); n > 0 {
		first := append(got.Rejected, pr.Rejected...)[0].Error
		a.opt.Log.Debug("records not accepted in exchange with neighbour", "peer", name, "node", nodeID,
			"rejected_here", len(got.Rejected), "rejected_there", len(pr.Rejected), "first", first)
	}
	if n := len(rejReports) + len(pr.ReportsRejected); n > 0 {
		first := append(rejReports, pr.ReportsRejected...)[0]
		a.opt.Log.Debug("node reports not accepted in exchange with neighbour", "peer", name, "node", nodeID,
			"rejected_here", len(rejReports), "rejected_there", len(pr.ReportsRejected), "first", first.ID+": "+first.Error)
	}
	if n := len(rejObs) + len(pr.ObsRejected); n > 0 {
		first := append(rejObs, pr.ObsRejected...)[0]
		a.opt.Log.Debug("enrollment observations not accepted in exchange with neighbour", "peer", name, "node", nodeID,
			"rejected_here", len(rejObs), "rejected_there", len(pr.ObsRejected), "first", first.Error)
	}
	return len(got.Rejected) == 0 && len(pr.Rejected) == 0 && len(rejReports) == 0 && len(pr.ReportsRejected) == 0 &&
		len(rejObs) == 0 && len(pr.ObsRejected) == 0 && !sr.More && !more && !moreReports && !moreObs, nil
}

// introduction is this node's own node record and its author's grant.
func (a *Agent) introduction() []state.Record {
	rec, ok := a.rep.Get(model.KindNode, a.id.NodeID())
	if !ok || rec.Deleted {
		return nil
	}
	out := []state.Record{rec}
	if g, ok := a.rep.Get(state.KindAdmin, string(rec.Author)); ok && !g.Deleted {
		out = append(out, g)
	}
	return out
}

// learnCaller applies the introduction of a caller this node does not
// know yet: only the caller's node record and the grant of its author,
// checked by their signatures like any record. A removed node stays
// removed (its tombstone wins), and a record from an unknown admin is
// refused.
func (a *Agent) learnCaller(from string, body []byte) {
	var req peerapi.SyncRequest
	if peerapi.Decode(bytes.NewReader(body), &req) != nil || len(req.Introduce) == 0 || len(req.Introduce) > 2 {
		return
	}
	var node *state.Record
	for i, r := range req.Introduce {
		if r.Kind == model.KindNode && r.ID == from && !r.Deleted {
			node = &req.Introduce[i]
		}
	}
	if node == nil {
		return
	}
	recs := []state.Record{*node}
	for _, r := range req.Introduce {
		if r.Kind == state.KindAdmin && r.ID == string(node.Author) {
			recs = append(recs, r)
		}
	}
	if resp := a.ApplyFromPeer(recs); resp.Applied > 0 {
		a.opt.Log.Info("learned a new neighbour from its own node record", "node", from)
	}
}

// fitRecords returns the longest prefix of recs that fits the message
// budget (at least one record) and whether records were left out. Missing
// sorts admin records first, so grants travel before what they authorize.
func fitRecords(recs []state.Record) ([]state.Record, bool) {
	size := 0
	for i, r := range recs {
		// JSON: base64 of payload and signature, the rest and some slack.
		size += (len(r.Payload)+len(r.Sig))*4/3 + len(r.Kind) + len(r.ID) + len(r.Author) + 128
		if size > peerRecordBudget && i > 0 {
			return recs[:i], true
		}
	}
	return recs, false
}

// peerCall makes one signed call to a neighbour.
func (a *Agent) peerCall(ctx context.Context, to, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, peerapi.CallTimeout)
	defer cancel()
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	auth := peerapi.NewAuth(method, a.rep.ClusterID(), a.id.NodeID(), to, a.opt.Now())
	auth.Sign(a.id.NodeKey, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+peerapi.Host(to)+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(peerapi.HeaderAuth, auth.Encode())
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.opt.PeerTransport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, peerapi.MaxBody+1))
	if err != nil {
		return err
	}
	if len(data) > peerapi.MaxBody {
		return errors.New("answer too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e peerapi.Error
		if json.Unmarshal(data, &e) == nil && e.Code != "" {
			return &e
		}
		return fmt.Errorf("answered %s", resp.Status)
	}
	if err := peerapi.Decode(bytes.NewReader(data), out); err != nil {
		return fmt.Errorf("bad answer: %w", err)
	}
	return nil
}

// ApplyFromPeer applies records a neighbour sent (docs/M3.md, 3.5): only
// the signature and trust rules decide, no device limit, undecodable
// records are kept. Changes are persisted and reconciled, not passed on.
func (a *Agent) ApplyFromPeer(recs []state.Record) peerapi.PushResponse {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	n, errs := a.rep.ApplyAll(recs)
	resp := peerapi.PushResponse{Applied: n}
	for _, err := range errs {
		resp.Rejected = append(resp.Rejected, peerapi.Rejection{Error: err.Error()})
	}
	if n > 0 {
		if err := a.opt.Store.ReplaceRecords(a.rep.Records(), nil); err != nil {
			a.opt.Log.Error("persist records", "err", err)
		}
		a.pruneObs()
		a.purgeCompromised()
		a.trigger()
	}
	return resp
}

// PeerHandler serves the peer listener: sync and push, each signed by a
// node of the cluster.
func (a *Agent) PeerHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+peerapi.PathSync, a.servePeer(peerapi.MethodSync, a.peerSync))
	mux.HandleFunc("POST "+peerapi.PathPush, a.servePeer(peerapi.MethodPush, a.peerPush))
	return mux
}

// NewPeerServer is the HTTP server for the peer listener: everything is
// bounded as for the client API, with room for a full message.
func NewPeerServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       peerapi.CallTimeout,
		WriteTimeout:      peerapi.CallTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

func (a *Agent) servePeer(method string, h func(from string, body []byte) (any, *apiErr)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, peerapi.MaxBody))
		if err != nil {
			writePeerErr(w, errf(http.StatusRequestEntityTooLarge, peerapi.CodeBadRequest, "body too large or unreadable"))
			return
		}
		auth, err := peerapi.DecodeAuth(r.Header.Get(peerapi.HeaderAuth), method)
		if err != nil {
			writePeerErr(w, errf(http.StatusBadRequest, peerapi.CodeBadRequest, err.Error()))
			return
		}
		removed, e := a.authenticatePeer(auth, body)
		if e != nil {
			writePeerErr(w, e)
			return
		}
		if removed {
			writeJSON(w, a.dismissal(auth.From))
			return
		}
		resp, e := h(auth.From, body)
		if e != nil {
			writePeerErr(w, e)
			return
		}
		writeJSON(w, resp)
	}
}

func writePeerErr(w http.ResponseWriter, e *apiErr) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	writeJSONBody(w, peerapi.Error{Code: e.code, Message: e.msg})
}

// errRemoved ends a round of a node that learned it was removed.
var errRemoved = errors.New("this node was removed from the cluster")

var errPeerUnauthorized = errf(http.StatusUnauthorized, peerapi.CodeUnauthorized, "request not authorized")

// authenticatePeer checks a neighbour's request: addressed to this node,
// signed by the key of a live node record other than this node's, for
// this cluster, fresh and not replayed. A sync signed by a removed node
// with the key in its tombstone passes too, as removed: it is answered
// with the tombstone only (dismissal).
func (a *Agent) authenticatePeer(auth *peerapi.Auth, body []byte) (removed bool, _ *apiErr) {
	self := a.id.NodeID()
	if auth.To != self {
		return false, errf(http.StatusBadRequest, peerapi.CodeWrongNode, "request is for another node")
	}
	key := a.nodeKey(auth.From)
	if key == nil && auth.Method == peerapi.MethodSync && auth.From != self {
		a.learnCaller(auth.From, body)
		key = a.nodeKey(auth.From)
		if key == nil {
			if t := a.nodeTombstone(auth.From); t != nil && t.NodeKey != nil {
				key, removed = ed25519.PublicKey(t.NodeKey), true
			}
		}
	}
	if key == nil || auth.From == self || !auth.Verify(key, body) {
		return false, errPeerUnauthorized
	}
	if auth.ClusterID != a.rep.ClusterID() {
		return false, errf(http.StatusForbidden, peerapi.CodeWrongCluster,
			fmt.Sprintf("request is for cluster %s; this node is in cluster %s", auth.ClusterID, a.rep.ClusterID()))
	}
	now := a.opt.Now()
	if !auth.Fresh(now) {
		return false, errf(http.StatusUnauthorized, peerapi.CodeUnauthorized, "request time is off; check the node clocks")
	}
	switch a.ps.nonces.add("peer/"+auth.From, auth.Nonce, auth.Time, now) {
	case nonceReplay:
		return false, errPeerUnauthorized
	case nonceFull:
		return false, errf(http.StatusTooManyRequests, peerapi.CodeRateLimited, "too many requests; try later")
	}
	return removed, nil
}

// dismissal answers the sync of a removed node (docs/M3.md, 7.3): its own
// tombstone and the grant of the tombstone's author, so it stops serving
// and exchanging even if the admin never reaches it, and nothing else (it
// learns no record made after its removal). The digest is this node's, so
// an agent before M3.5, which pushes what this node lacks before it
// notices, pushes little (and is refused).
func (a *Agent) dismissal(node string) peerapi.SyncResponse {
	resp := peerapi.SyncResponse{Features: a.peerFeat, Digest: a.rep.Digest()}
	rec, ok := a.rep.Get(model.KindNode, node)
	if !ok || !rec.Deleted {
		return resp
	}
	resp.Missing = []state.Record{rec}
	if g, ok := a.rep.Get(state.KindAdmin, string(rec.Author)); ok && !g.Deleted {
		resp.Missing = append(resp.Missing, g)
	}
	a.opt.Log.Info("a removed node called in; told it was removed", "node", node)
	return resp
}

// nodeKey returns the node key of a live, valid node record, or nil.
func (a *Agent) nodeKey(nodeID string) ed25519.PublicKey {
	rec, ok := a.rep.Get(model.KindNode, nodeID)
	if !ok || rec.Deleted {
		return nil
	}
	e, err := model.Decode(rec)
	if err != nil || e == nil {
		return nil
	}
	return ed25519.PublicKey(e.(*model.Node).NodeKey)
}

func (a *Agent) peerSync(from string, body []byte) (any, *apiErr) {
	var req peerapi.SyncRequest
	if err := peerapi.Decode(bytes.NewReader(body), &req); err != nil {
		return nil, errf(http.StatusBadRequest, peerapi.CodeBadRequest, "malformed request")
	}
	a.setNeighbourFeatures(from, req.Features)
	missing, more := fitRecords(a.rep.Missing(req.Digest))
	resp := peerapi.SyncResponse{Features: a.peerFeat, Missing: missing, More: more, Digest: a.rep.Digest()}
	if a.reportsEnabled() && peerapi.HasFeature(req.Features, peerapi.FeatureReports) {
		a.ownReport()
		var moreReports bool
		resp.Reports, moreReports = a.missingReports(req.ReportDigest)
		resp.More = resp.More || moreReports
		resp.ReportDigest = a.reportDigest()
	}
	if a.obsEnabled() && peerapi.HasFeature(req.Features, peerapi.FeatureEnrollObs) {
		var moreObs bool
		resp.Obs, moreObs = a.missingObs(req.ObsDigest)
		resp.More = resp.More || moreObs
		resp.ObsDigest = a.obsDigest()
	}
	return resp, nil
}

func (a *Agent) peerPush(_ string, body []byte) (any, *apiErr) {
	var req peerapi.PushRequest
	if err := peerapi.Decode(bytes.NewReader(body), &req); err != nil {
		return nil, errf(http.StatusBadRequest, peerapi.CodeBadRequest, "malformed request")
	}
	// Records first: a report or an observation of a node whose record
	// comes in the same push verifies then, and an observation of a device
	// whose record comes with it is kept.
	resp := a.ApplyFromPeer(req.Records)
	resp.ReportsApplied, resp.ReportsRejected = a.AcceptReports(req.Reports)
	resp.ObsApplied, resp.ObsRejected = a.AcceptObs(req.Obs)
	return resp, nil
}
