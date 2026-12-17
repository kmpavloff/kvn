package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// Root recovery of one or several servers (docs/ARCHITECTURE.md 5.5,
// docs/M3.md 7.6).
//
// A recovery into an empty home logs in to every listed server (all of
// them, before anything changes), reads their records (verified with the
// old root key, which must be the same on all), merges them, re-signs the
// union once with a new root key made here and moves every server to it
// with that one set. A server that was not reachable then is recovered
// later in the same home: its records are merged with the copy of the old
// records the first recovery kept (recovery.json), what changed is
// re-signed (unless the new cluster changed it since), and it moves to the
// same root. A server moved by an interrupted run is recognised by its
// cluster ID and just joins the home.

// RecoverHost is one server to recover.
type RecoverHost struct {
	LoginRequest
	// Name for the server in this home (default: its name in the cluster).
	Name string
}

// RecoverRequest moves servers to a new root key, made in this (empty)
// home, or to the root of an earlier recovery in this home.
type RecoverRequest struct {
	// The server (LoginRequest and Name) and more servers (Hosts); at
	// least one in all.
	LoginRequest
	Name  string
	Hosts []RecoverHost
	// KeepOldSSHKeys keeps other kvn cluster SSH keys (and the admin
	// device keys of the old cluster) authorized for root.
	KeepOldSSHKeys bool
	// SkipFailed: a server that cannot be logged in to or is not in the
	// old cluster is left out (Failed in the result) instead of failing the
	// recovery; it fails only if no server is left.
	SkipFailed bool
	// OldRootKey, if set, is the root key of the cluster to recover from:
	// a server of another cluster fails (foreign_cluster).
	OldRootKey ed25519.PublicKey
	// Records are records of the old cluster this device holds; they are
	// merged with the servers' (checked with the old root key).
	Records []state.Record
}

func (r *RecoverRequest) hosts() []RecoverHost {
	var out []RecoverHost
	if r.Host != "" {
		out = append(out, RecoverHost{LoginRequest: r.LoginRequest, Name: r.Name})
	}
	out = append(out, r.Hosts...)
	for i := range out {
		out[i].defaults()
	}
	return out
}

// RecoveredServer is a server moved to the new root.
type RecoveredServer struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	NodeID string `json:"node_id"`
	// Already: an earlier run had moved it.
	Already bool `json:"already"`
}

// RecoverResult describes a completed recovery.
type RecoverResult struct {
	ClusterID    string `json:"cluster_id"`
	OldClusterID string `json:"old_cluster_id"`
	ClusterName  string `json:"cluster_name"`
	// Server and NodeID: the first recovered server.
	Server  string            `json:"server"`
	NodeID  string            `json:"node_id"`
	Servers []RecoveredServer `json:"servers"`
	// RemovedSSHKeys is how many old cluster SSH keys were removed from
	// the servers (-1: kept on request).
	RemovedSSHKeys int `json:"removed_ssh_keys"`
	// OtherServers is how many nodes of the cluster this home cannot log
	// in to yet (Others: their names): each stays in the old cluster until
	// it is recovered the same way, or is removed.
	OtherServers int      `json:"other_servers"`
	Others       []string `json:"others"`
	// Failed are the servers left out with SkipFailed (cluster.takeover):
	// why each could not be moved; they are among Others when the records
	// know them.
	Failed []FailedServer `json:"failed,omitempty"`
}

// FailedServer is a server a recovery left out.
type FailedServer struct {
	Name  string `json:"name"`
	Host  string `json:"host"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error"`
}

// Conn is a root shell on a server and connections from it to the agent's
// loopback API: an SSH connection (*sshx.Client), or a test's.
type Conn interface {
	Run(ctx context.Context, cmd string, stdin io.Reader) (string, error)
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

func (a *Admin) login(ctx context.Context, cfg provision.Config) (Conn, error) {
	if a.Login != nil {
		return a.Login(ctx, cfg)
	}
	c, err := provision.Login(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// recoveryState is recovery.json: the old cluster, the merged copy of its
// records, and the latest version this home re-signed them with (a record
// of the new cluster with a later version was changed since and wins over
// the old cluster's). NewRecords holds the new records until the home is
// complete (an interrupted first recovery).
type recoveryState struct {
	OldClusterID string         `json:"old_cluster_id"`
	OldRootKey   []byte         `json:"old_root_key"`
	OldRecords   []state.Record `json:"old_records"`
	CarriedUntil state.HLC      `json:"carried_until"`
	NewRecords   []state.Record `json:"new_records,omitempty"`
}

// RecoveryContinues reports whether this home can take more servers of
// the cluster it was recovered from (an earlier recovery left its state).
func (a *Admin) RecoveryContinues() bool {
	var st recoveryState
	return a.Home.Initialized() && a.Home.RecoveryState(&st) == nil && st.OldClusterID != ""
}

// SetAsideDamagedHome renames the home directory to aside if a file in it
// is damaged (admin.ErrCorrupt), so that a root recovery can start in a
// new, empty home; nothing is deleted. It reports whether it did. The
// app calls it when a root recovery is asked for and the home cannot be
// read (docs/M2.md, section 5); the CLI recovers into a new home instead.
func (a *Admin) SetAsideDamagedHome(ctx context.Context, aside string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return false, errorf(CodeBusy, "a root recovery into this home is already running")
	}
	err := a.Home.Check()
	if err == nil || !errors.Is(err, admin.ErrCorrupt) {
		return false, err
	}
	if err := os.Rename(a.Home.Dir, aside); err != nil {
		return false, err
	}
	logf(ctx, "the admin data could not be read; it was set aside as %s, the recovery starts with new data", filepath.Base(aside))
	return true, nil
}

// recoverRun is one server of a recovery.
type recoverRun struct {
	h      RecoverHost
	label  string
	c      Conn
	api    *agentapi.Client
	info   *agentapi.Info
	pinned func() ssh.PublicKey
	moved  bool // on the new root before this run
}

// Recover moves servers to a new root key after every admin key is lost
// (kvn admin recover). See the package comment above.
func (a *Admin) Recover(ctx context.Context, req RecoverRequest) (*RecoverResult, error) {
	hosts := req.hosts()
	if len(hosts) == 0 {
		return nil, errorf(CodeBadRequest, "admin recover: --host is required")
	}
	for _, h := range hosts {
		if h.Host == "" {
			return nil, errorf(CodeBadRequest, "admin recover: a host is empty")
		}
		if h.Name != "" && !model.ValidID(h.Name) {
			return nil, errorf(CodeBadRequest, "admin recover: name may contain only letters, digits, '.', '_' and '-'")
		}
	}
	a.mu.Lock()
	if a.recovering {
		a.mu.Unlock()
		return nil, errorf(CodeBusy, "a root recovery into this home is already running")
	}
	var st recoveryState
	haveState := a.Home.RecoveryState(&st) == nil
	cont := a.Home.Initialized()
	var priv ed25519.PrivateKey
	var signer ssh.Signer
	var authorized []byte
	var newRoot ed25519.PublicKey
	var err error
	if !cont && (a.joining || a.Home.JoinPending()) {
		a.mu.Unlock()
		return nil, errorf(CodeBusy, "this device is joining a network as an admin; cancel that first")
	}
	if cont {
		if !haveState {
			a.mu.Unlock()
			return nil, &Error{Code: CodeAlreadyInitialized, Err: fmt.Errorf("admin: %s is %w and holds no earlier recovery; recover into a new home",
				a.Home.Dir, admin.ErrAlreadyInitialized)}
		}
		if priv, err = a.Home.AdminKey(); err == nil {
			if signer, authorized, err = a.Home.ClusterSSH(); err == nil {
				newRoot, err = a.Home.RootKey()
			}
		}
	} else {
		priv, signer, authorized, err = a.Home.PrepareRecovery()
		if err == nil {
			newRoot = priv.Public().(ed25519.PublicKey)
		}
	}
	if err == nil {
		a.recovering = true
	}
	a.mu.Unlock()
	req.Password, req.Hosts = "", nil // hosts has the copies, each cleared after its login
	defer func() {
		for i := range hosts {
			hosts[i].Password = ""
		}
	}()
	if err != nil {
		return nil, err
	}
	defer func() {
		a.mu.Lock()
		a.recovering = false
		a.mu.Unlock()
	}()
	newID := string(state.KeyIDOf(newRoot))
	rep := reporter(ctx)

	// 1. Log in to every server before anything changes.
	runs := make([]*recoverRun, 0, len(hosts))
	defer func() {
		for _, r := range runs {
			r.c.Close()
		}
	}()
	// undo takes the new cluster SSH key off the servers not moved (a
	// failed recovery leaves no key behind that nobody uses).
	undo := func(rs []*recoverRun) {
		for _, r := range rs {
			if r.info != nil && r.info.ClusterID == newID {
				continue
			}
			if err := provision.UnauthorizeKey(context.WithoutCancel(ctx), r.c, authorized); err != nil {
				logf(ctx, "warning: %s: could not remove the new cluster SSH key: %v", r.label, err)
			}
		}
	}
	var failed []FailedServer
	var firstErr error
	// leave drops a server that failed (SkipFailed), or fails the recovery.
	leave := func(h RecoverHost, label string, err error) error {
		if firstErr == nil {
			firstErr = err
		}
		if !req.SkipFailed {
			undo(runs)
			if CodeOf(err) != "" {
				return &Error{Code: CodeOf(err), Err: fmt.Errorf("%s: %w", label, err)}
			}
			return fmt.Errorf("%s: %w", label, err)
		}
		logf(ctx, "warning: %s: %v; left out", label, err)
		failed = append(failed, FailedServer{Name: h.Name, Host: h.Host, Code: CodeOf(err), Error: err.Error()})
		return nil
	}
	drop := func(r *recoverRun, err error) error {
		undo([]*recoverRun{r})
		r.c.Close()
		for i, x := range runs {
			if x == r {
				runs = append(runs[:i], runs[i+1:]...)
				break
			}
		}
		return leave(r.h, r.label, err)
	}
	for i := range hosts {
		h := &hosts[i]
		label := h.Name
		if label == "" {
			label = h.Host
		}
		hostKey, pinned := hostKeyCallback(ctx, nil, h.HostKeyFingerprint, "host key changed during the session")
		c, err := a.login(ctx, provision.Config{
			Target:        sshx.Target{Host: h.Host, Port: h.Port, User: h.User},
			Password:      h.Password,
			LoginKeys:     h.LoginKeys,
			ClusterKey:    signer,
			AuthorizedKey: authorized,
			HostKey:       hostKey,
			Progress:      func(ev provision.Event) { ev.Server = label; rep.Step(ev) },
		})
		h.Password = ""
		if err != nil {
			if err := leave(*h, label, err); err != nil {
				return nil, err
			}
			continue
		}
		r := &recoverRun{h: *h, label: label, c: c, api: agentapi.NewClient("", c.DialContext), pinned: pinned}
		runs = append(runs, r)
		if r.info, err = r.api.Info(ctx); err != nil {
			if err := drop(r, fmt.Errorf("kvn agent on the server: %w", err)); err != nil {
				return nil, err
			}
		}
	}

	// 2. One old cluster, the one of an earlier recovery if any.
	var oldRoot ed25519.PublicKey
	oldID := st.OldClusterID
	if haveState {
		oldRoot = st.OldRootKey
	}
	if len(req.OldRootKey) == ed25519.PublicKeySize {
		if oldID != "" && oldID != string(state.KeyIDOf(req.OldRootKey)) {
			undo(runs)
			return nil, fmt.Errorf("this home recovers cluster %s, not %s", oldID, state.KeyIDOf(req.OldRootKey))
		}
		oldRoot, oldID = req.OldRootKey, string(state.KeyIDOf(req.OldRootKey))
	}
	for _, r := range append([]*recoverRun(nil), runs...) {
		if r.info.ClusterID == newID {
			r.moved = true
			continue
		}
		var err error
		switch {
		case len(r.info.RootKey) != ed25519.PublicKeySize || string(state.KeyIDOf(r.info.RootKey)) != r.info.ClusterID:
			err = provision.ErrAgentTooOld
		case oldID != "" && r.info.ClusterID != oldID:
			err = &Error{Code: CodeForeignCluster, Err: fmt.Errorf("it is in cluster %s, not %s: recover it into another home", r.info.ClusterID, oldID)}
		case oldID == "":
			oldID, oldRoot = r.info.ClusterID, r.info.RootKey
		}
		if err != nil {
			if err := drop(r, err); err != nil {
				return nil, err
			}
		}
	}
	if len(runs) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no server")
		}
		if CodeOf(firstErr) != "" {
			return nil, &Error{Code: CodeOf(firstErr), Err: fmt.Errorf("no server could be moved: %w", firstErr)}
		}
		return nil, fmt.Errorf("no server could be moved: %w", firstErr)
	}
	if oldID == "" {
		// Every server was moved by an earlier run, which did not save
		// its state: nothing to merge.
		if !cont && !haveState {
			undo(runs)
			return nil, errors.New("these servers are already on the root key of this home, but the recovery state is missing")
		}
	}

	// 3. The new records: those of this home, or of an interrupted run.
	var newRep *state.Replica
	switch {
	case cont:
		if newRep, err = a.Home.Replica(); err != nil {
			undo(runs)
			return nil, err
		}
	default:
		newRep = state.NewReplica(newRoot)
		if _, errs := newRep.ApplyAll(st.NewRecords); len(errs) > 0 {
			undo(runs)
			return nil, fmt.Errorf("saved recovery records do not verify: %v", errs[0])
		}
	}

	// 4. Merge the old records and re-sign what is new.
	if oldID != "" {
		old := state.NewReplica(oldRoot)
		if _, errs := old.ApplyAll(st.OldRecords); len(errs) > 0 {
			undo(runs)
			return nil, fmt.Errorf("saved old records do not verify: %v", errs[0])
		}
		prev := map[string]state.Record{}
		for _, r := range old.Records() {
			prev[r.Kind+"/"+r.ID] = r
		}
		// This device's own copy (a takeover), after prev: new to carry.
		if len(req.Records) > 0 {
			_, errs := old.ApplyAll(req.Records)
			for _, err := range errs {
				if !errors.Is(err, state.ErrRevoked) {
					logf(ctx, "warning: a record of this device does not verify with the old root key, not carried over: %v", err)
				}
			}
		}
		for _, r := range runs {
			if r.moved {
				continue
			}
			sr, err := r.api.Sync(ctx, agentapi.SyncRequest{Digest: old.Digest()})
			if err != nil {
				undo(runs)
				return nil, fmt.Errorf("%s: read records: %w", r.label, err)
			}
			_, errs := old.ApplyAll(sr.Missing)
			for _, err := range errs {
				logf(ctx, "warning: %s: record does not verify with the old root key, not carried over: %v", r.label, err)
			}
		}
		n, err := resignChanged(old, prev, newRep, priv, &st)
		if err != nil {
			undo(runs)
			return nil, err
		}
		for _, r := range runs {
			if r.moved {
				continue
			}
			rep.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Progress, Server: r.label,
				Message: fmt.Sprintf("%d records re-signed with the new root key", n), MessageID: "reroot.resigned",
				MessageArgs: map[string]string{"count": fmt.Sprint(n)}})
		}
		st.OldClusterID, st.OldRootKey, st.OldRecords = oldID, oldRoot, old.Records()
		for _, id := range adminKeysOf(old) {
			logf(ctx, "  admin key %s loses access", id)
		}
	}
	// How to log in to the servers moved now (docs/ADMINS.md, 4.4).
	for _, r := range runs {
		k := r.pinned()
		if k == nil {
			continue
		}
		s := model.ServerSSH{Host: r.h.Host, Port: r.h.Port, HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}
		if s.Port == 0 {
			s.Port = 22
		}
		v, _ := model.NewView(newRep)
		if v.Nodes[r.info.NodeID] == nil || serverSSHs(newRep, v)[r.info.NodeID] == s {
			continue
		}
		if _, err := admin.Sign(newRep, priv, model.KindServerSSH, r.info.NodeID, s, false); err != nil {
			undo(runs)
			return nil, err
		}
	}
	// The node-to-node credential is always new (the owner of the lost
	// root knew the old one).
	if rec, ok := newRep.Get(model.KindPeering, newID); !ok || rec.Deleted {
		if _, err := admin.Sign(newRep, priv, model.KindPeering, newID, model.Peering{VLESSUUID: model.NewUUID()}, false); err != nil {
			undo(runs)
			return nil, err
		}
	}
	if !cont {
		st.NewRecords = newRep.Records()
	}
	// Saved before any server moves: a run interrupted from here on is
	// repeated with the same records.
	if err := a.Home.SaveRecoveryState(&st); err != nil {
		undo(runs)
		return nil, err
	}

	// 5. Move the servers, one set for all.
	set := newRep.Records()
	for i, r := range runs {
		if r.moved {
			rep.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Skipped, Server: r.label,
				Message: "already done by an earlier, interrupted run", MessageID: "reroot.already_done"})
			continue
		}
		res, err := provision.Reroot(ctx, r.c, agentapi.RerootRequest{RootKey: newRoot, Records: set})
		if err != nil {
			rep.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Failed, Server: r.label, Message: err.Error()})
			undo(runs[i:])
			var done []string
			for _, x := range runs[:i] {
				done = append(done, x.label)
			}
			msg := fmt.Sprintf("%s: %v", r.label, err)
			if len(done) > 0 {
				msg += "; already moved: " + strings.Join(done, ", ") + " (repeat the command to finish)"
			}
			if code := CodeOf(err); code != "" {
				return nil, &Error{Code: code, Err: errors.New(msg)}
			}
			return nil, errors.New(msg)
		}
		rep.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Done, Server: r.label,
			Message:   fmt.Sprintf("node %s moved from cluster %s to %s; old database saved as %s", res.NodeID, res.OldClusterID, res.ClusterID, res.Backup),
			MessageID: "reroot.done", MessageArgs: map[string]string{"node": res.NodeID, "from": res.OldClusterID, "to": res.ClusterID, "backup": res.Backup}})
	}
	if oldID != "" {
		logf(ctx, "  root key %s loses access", oldID)
	}

	// 6. The agents come back with the new root; pull their records.
	for _, r := range runs {
		info, err := waitRoot(ctx, r.api, newID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.label, err)
		}
		r.info = info
		sr, err := r.api.Sync(ctx, agentapi.SyncRequest{Digest: newRep.Digest()})
		if err != nil {
			return nil, fmt.Errorf("%s: sync records: %w", r.label, err)
		}
		if _, errs := newRep.ApplyAll(sr.Missing); len(errs) > 0 {
			return nil, fmt.Errorf("%s: the server's records do not verify with the new root key: %v", r.label, errs[0])
		}
	}

	// 7. The home.
	v, _ := model.NewView(newRep)
	var servers []admin.Server
	res := &RecoverResult{ClusterID: newID, OldClusterID: oldID, RemovedSSHKeys: -1, Servers: []RecoveredServer{}, Others: []string{}, Failed: failed}
	for _, r := range runs {
		name := r.h.Name
		if n, ok := v.Nodes[r.info.NodeID]; ok && name == "" && model.ValidID(n.Name) {
			name = n.Name
		}
		if name == "" {
			name = r.h.Host
		}
		servers = append(servers, admin.Server{Name: name, Host: r.h.Host, SSHPort: r.h.Port,
			HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(r.pinned()))), NodeID: r.info.NodeID})
		res.Servers = append(res.Servers, RecoveredServer{Name: name, Host: r.h.Host, NodeID: r.info.NodeID, Already: r.moved})
	}
	res.Server, res.NodeID = res.Servers[0].Name, res.Servers[0].NodeID
	res.ClusterName = v.ClusterName
	if res.ClusterName == "" {
		res.ClusterName = "kvn"
	}
	a.mu.Lock()
	if cont {
		for _, s := range servers {
			if err = a.Home.PutServer(s); err != nil {
				break
			}
		}
		if err == nil {
			err = a.Home.SaveReplica(newRep)
		}
	} else {
		err = a.Home.CompleteRecovery(admin.Config{ClusterName: res.ClusterName, ClusterID: newID}, servers, newRep)
		if err == nil {
			st.NewRecords = nil
			err = a.Home.SaveRecoveryState(&st)
		}
	}
	var all []admin.Server
	if err == nil {
		all, err = a.Home.Servers()
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if cont && len(all) > len(servers) {
		// The re-signed records go to the servers recovered before, and
		// theirs to the new ones.
		a.mu.Lock()
		c, err := a.open(ctx, true)
		if err == nil {
			c.Close()
		} else {
			logf(ctx, "warning: sync with the other servers: %v", err)
		}
		a.mu.Unlock()
	}
	for _, id := range unmanagedNodes(v, all) {
		res.Others = append(res.Others, v.Nodes[id].Name)
	}
	res.OtherServers = len(res.Others)
	if !req.KeepOldSSHKeys {
		res.RemovedSSHKeys = 0
		// The admin device keys of the old cluster go too; those of this
		// cluster (a recovery continued later) stay.
		admins := wantedSSHLines(newRep)
		for _, r := range runs {
			n, err := provision.RemoveOtherClusterKeys(ctx, r.c, authorized, admins)
			if err != nil {
				return nil, fmt.Errorf("admin home saved, but the old cluster SSH keys could not be removed from %s: %w", r.label, err)
			}
			res.RemovedSSHKeys += n
			logf(ctx, "[ok] Removed %d old kvn SSH key(s) from root's authorized_keys on %s", n, r.label)
		}
	}
	return res, nil
}

const rerootTitle = "Re-root the server"

// resignChanged re-signs, with priv into newRep, the records of old that
// move to the new root (model.Reroot) and are new or newer than in prev
// (the old records carried before), unless newRep holds a version of the
// record made after the last carry (the new cluster changed it since: its
// version wins). It returns how many it re-signed and advances
// st.CarriedUntil.
func resignChanged(old *state.Replica, prev map[string]state.Record, newRep *state.Replica, priv ed25519.PrivateKey, st *recoveryState) (int, error) {
	carry, _ := model.Reroot(old.Records(), old.ClusterID(), newRep.ClusterID())
	n := 0
	for _, r := range carry {
		srcID := r.ID
		if r.Kind == model.KindCluster {
			srcID = old.ClusterID()
		}
		o, _ := old.Get(r.Kind, srcID)
		if p, ok := prev[r.Kind+"/"+srcID]; ok && p.Version == o.Version && bytes.Equal(p.Sig, o.Sig) {
			continue // carried already
		}
		if cur, ok := newRep.Get(r.Kind, r.ID); ok && st.CarriedUntil.Compare(cur.Version) < 0 {
			continue // changed in the new cluster since
		}
		r.Version = newRep.Clock.Now()
		r.Sign(priv)
		if _, err := newRep.Apply(r); err != nil {
			return n, fmt.Errorf("re-signed record %s/%s rejected: %w", r.Kind, r.ID, err)
		}
		if st.CarriedUntil.Compare(r.Version) < 0 {
			st.CarriedUntil = r.Version
		}
		n++
	}
	return n, nil
}

// adminKeysOf lists the live admin grants of rep (they lose access).
func adminKeysOf(rep *state.Replica) []string {
	var out []string
	for _, a := range model.Admins(rep) {
		if !a.Root && !a.Revoked {
			out = append(out, a.ID)
		}
	}
	return out
}

// waitRoot waits until the agent answers with the new cluster ID.
func waitRoot(ctx context.Context, api *agentapi.Client, newID string) (*agentapi.Info, error) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		info, err := api.Info(ctx)
		if err == nil && info.ClusterID == newID {
			return info, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("the agent did not come back with the new root key %s: %v", newID, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
