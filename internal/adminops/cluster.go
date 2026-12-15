package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// ClusterInfo describes the cluster of this home.
type ClusterInfo struct {
	Initialized bool   `json:"initialized"`
	Name        string `json:"name,omitempty"`
	ID          string `json:"id,omitempty"`
	// AdminKey is this home's admin key ID; Root tells whether it is the
	// cluster root key (needed to revoke admin keys).
	AdminKey string `json:"admin_key,omitempty"`
	Root     bool   `json:"root"`
	Servers  int    `json:"servers"`
	Clients  int    `json:"clients"`
	Devices  int    `json:"devices"`
}

// CreateCluster creates the admin key, the cluster SSH key and the
// cluster (kvn init).
func (a *Admin) CreateCluster(ctx context.Context, name string) (*ClusterInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return nil, errorf(CodeBusy, "a root recovery into this home is running")
	}
	if _, err := a.Home.Init(name); err != nil {
		return nil, err
	}
	return a.clusterInfo()
}

// ClusterState reports the cluster from the local state (no network). An
// uninitialized home is not an error: Initialized is false.
func (a *Admin) ClusterState(ctx context.Context) (*ClusterInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.Home.Initialized() {
		return &ClusterInfo{}, nil
	}
	return a.clusterInfo()
}

func (a *Admin) clusterInfo() (*ClusterInfo, error) {
	cfg, err := a.Home.Config()
	if err != nil {
		return nil, err
	}
	priv, err := a.Home.AdminKey()
	if err != nil {
		return nil, err
	}
	rep, err := a.Home.Replica()
	if err != nil {
		return nil, err
	}
	servers, err := a.Home.Servers()
	if err != nil {
		return nil, err
	}
	v, _ := model.NewView(rep)
	me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
	name := cfg.ClusterName
	if v.ClusterName != "" {
		name = v.ClusterName
	}
	return &ClusterInfo{Initialized: true, Name: name, ID: cfg.ClusterID, AdminKey: me, Root: me == cfg.ClusterID,
		Servers: len(servers), Clients: len(v.Clients), Devices: len(v.Devices)}, nil
}

// LoginRequest is how to log in to a server over SSH for the first time.
type LoginRequest struct {
	Host string
	Port int    // default 22
	User string // default root; or a user with sudo rights
	// Password for SSH and sudo; never stored or reported.
	Password string
	// LoginKeys are extra SSH keys for the login (e.g. one the hoster
	// installed).
	LoginKeys []ssh.Signer
	// HostKeyFingerprint (SHA256:...) is the expected host key; empty:
	// trust on first use.
	HostKeyFingerprint string
}

func (l *LoginRequest) defaults() {
	if l.Port == 0 {
		l.Port = 22
	}
	if l.User == "" {
		l.User = "root"
	}
}

// hostKeyCallback pins the first host key seen (or the given one) for all
// connections of a run. what describes a mismatch with pinned.
func hostKeyCallback(ctx context.Context, pinned ssh.PublicKey, fingerprint, what string) (ssh.HostKeyCallback, func() ssh.PublicKey) {
	var mu sync.Mutex
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()
		if pinned != nil {
			if !bytes.Equal(pinned.Marshal(), key.Marshal()) {
				return errorf(CodeHostKey, "%s: got %s, expected %s", what, sshx.Fingerprint(key), sshx.Fingerprint(pinned))
			}
			return nil
		}
		fp := sshx.Fingerprint(key)
		if fingerprint != "" && fp != fingerprint {
			return errorf(CodeHostKey, "host key fingerprint %s does not match --host-key %s", fp, fingerprint)
		}
		if fingerprint == "" {
			logf(ctx, "trusting host key %s on first use", fp)
		}
		pinned = key
		return nil
	}
	return cb, func() ssh.PublicKey { mu.Lock(); defer mu.Unlock(); return pinned }
}

// RecoverRequest moves a server to a new root key made in this (empty)
// home, through root access to the server (docs/ARCHITECTURE.md 5.5).
type RecoverRequest struct {
	LoginRequest
	// Name for the server in this home (default: its name in the cluster).
	Name string
	// KeepOldSSHKeys keeps other kvn cluster SSH keys authorized for root.
	KeepOldSSHKeys bool
}

// RecoverResult describes a completed recovery.
type RecoverResult struct {
	ClusterID    string `json:"cluster_id"`
	OldClusterID string `json:"old_cluster_id"`
	ClusterName  string `json:"cluster_name"`
	Server       string `json:"server"`
	NodeID       string `json:"node_id"`
	// RemovedSSHKeys is how many old cluster SSH keys were removed (-1:
	// kept on request).
	RemovedSSHKeys int `json:"removed_ssh_keys"`
	// OtherServers is how many other servers the old cluster lists; they
	// stay in it until each is recovered the same way.
	OtherServers int `json:"other_servers"`
}

// Recover makes a fresh admin home through root access to a server after
// every admin key is lost: it moves the server to a new root key generated
// here (a new cluster ID), re-signing the server's records with it.
// Devices keep working; old admin keys lose all power over it.
func (a *Admin) Recover(ctx context.Context, req RecoverRequest) (*RecoverResult, error) {
	req.defaults()
	if req.Host == "" {
		return nil, errorf(CodeBadRequest, "admin recover: --host is required")
	}
	if req.Name != "" && !model.ValidID(req.Name) {
		return nil, errorf(CodeBadRequest, "admin recover: name may contain only letters, digits, '.', '_' and '-'")
	}
	a.mu.Lock()
	if a.recovering {
		a.mu.Unlock()
		return nil, errorf(CodeBusy, "a root recovery into this home is already running")
	}
	priv, signer, authorized, err := a.Home.PrepareRecovery()
	if err == nil {
		a.recovering = true
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer func() {
		a.mu.Lock()
		a.recovering = false
		a.mu.Unlock()
	}()
	newRoot := priv.Public().(ed25519.PublicKey)
	newID := string(state.KeyIDOf(newRoot))
	hostKey, pinned := hostKeyCallback(ctx, nil, req.HostKeyFingerprint, "host key changed during the session")
	c, err := provision.Login(ctx, provision.Config{
		Target:        sshx.Target{Host: req.Host, Port: req.Port, User: req.User},
		Password:      req.Password,
		LoginKeys:     req.LoginKeys,
		ClusterKey:    signer,
		AuthorizedKey: authorized,
		HostKey:       hostKey,
		Progress:      reporter(ctx).Step,
	})
	req.Password = ""
	if err != nil {
		return nil, err
	}
	defer c.Close()

	api := agentapi.NewClient("", c.DialContext)
	info, err := api.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("kvn agent on the server: %w", err)
	}
	oldID := info.ClusterID
	if oldID == newID {
		reporter(ctx).Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Skipped,
			Message: "already done by an earlier, interrupted run", MessageID: "reroot.already_done"})
	} else if err := reroot(ctx, c, api, info, priv); err != nil {
		// Do not leave the new cluster key behind on a failed recovery.
		if uerr := provision.UnauthorizeKey(context.WithoutCancel(ctx), c, authorized); uerr != nil {
			logf(ctx, "warning: could not remove the new cluster SSH key from the server: %v", uerr)
		}
		return nil, err
	}

	// The agent restarts with the new root; pull its records.
	rep := state.NewReplica(newRoot)
	deadline := time.Now().Add(60 * time.Second)
	for {
		info, err = api.Info(ctx)
		if err == nil && info.ClusterID == newID {
			break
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
	sr, err := api.Sync(ctx, agentapi.SyncRequest{Digest: rep.Digest()})
	if err != nil {
		return nil, fmt.Errorf("sync records: %w", err)
	}
	if _, errs := rep.ApplyAll(sr.Missing); len(errs) > 0 {
		return nil, fmt.Errorf("the server's records do not verify with the new root key: %v", errs[0])
	}

	v, _ := model.NewView(rep)
	srvName := req.Name
	if n, ok := v.Nodes[info.NodeID]; ok && srvName == "" && model.ValidID(n.Name) {
		srvName = n.Name
	}
	if srvName == "" {
		srvName = req.Host
	}
	clusterName := v.ClusterName
	if clusterName == "" {
		clusterName = "kvn"
	}
	srv := admin.Server{
		Name:    srvName,
		Host:    req.Host,
		SSHPort: req.Port,
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pinned()))),
		NodeID:  info.NodeID,
	}
	a.mu.Lock()
	err = a.Home.CompleteRecovery(admin.Config{ClusterName: clusterName, ClusterID: newID}, []admin.Server{srv}, rep)
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	res := &RecoverResult{ClusterID: newID, OldClusterID: oldID, ClusterName: clusterName, Server: srvName,
		NodeID: info.NodeID, RemovedSSHKeys: -1}
	if !req.KeepOldSSHKeys {
		n, err := provision.RemoveOtherClusterKeys(ctx, c, authorized)
		if err != nil {
			return nil, fmt.Errorf("admin home saved, but the old cluster SSH keys could not be removed: %w", err)
		}
		res.RemovedSSHKeys = n
		logf(ctx, "[ok] Removed %d old kvn cluster SSH key(s) from root's authorized_keys on this server", n)
	}
	for id := range v.Nodes {
		if id != info.NodeID {
			res.OtherServers++
		}
	}
	return res, nil
}

const rerootTitle = "Re-root the server"

// reroot re-signs the server's records with the new root key and has the
// agent switch to it.
func reroot(ctx context.Context, c *sshx.Client, api *agentapi.Client, info *agentapi.Info, priv ed25519.PrivateKey) error {
	if len(info.RootKey) != ed25519.PublicKeySize || string(state.KeyIDOf(info.RootKey)) != info.ClusterID {
		return provision.ErrAgentTooOld
	}
	old := state.NewReplica(info.RootKey)
	sr, err := api.Sync(ctx, agentapi.SyncRequest{Digest: old.Digest()})
	if err != nil {
		return fmt.Errorf("read records: %w", err)
	}
	_, errs := old.ApplyAll(sr.Missing)
	for _, err := range errs {
		logf(ctx, "warning: server record does not verify, not carried over: %v", err)
	}
	carry, dropped, err := ResignForReroot(old, priv)
	if err != nil {
		return err
	}
	r := reporter(ctx)
	r.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Progress,
		Message: fmt.Sprintf("%d records re-signed with the new root key", len(carry)), MessageID: "reroot.resigned",
		MessageArgs: map[string]string{"count": fmt.Sprint(len(carry))}})
	res, err := provision.Reroot(ctx, c, agentapi.RerootRequest{RootKey: priv.Public().(ed25519.PublicKey), Records: carry})
	if err != nil {
		return err
	}
	r.Step(provision.Event{Step: "reroot", Title: rerootTitle, Status: provision.Done,
		Message:   fmt.Sprintf("node %s moved from cluster %s to %s; old database saved as %s", res.NodeID, res.OldClusterID, res.ClusterID, res.Backup),
		MessageID: "reroot.done", MessageArgs: map[string]string{"node": res.NodeID, "from": res.OldClusterID, "to": res.ClusterID, "backup": res.Backup}})
	logf(ctx, "  root key %s loses access", info.ClusterID)
	for _, id := range dropped {
		logf(ctx, "  admin key %s loses access", id)
	}
	return nil
}

// ResignForReroot returns old's records that move to the new root key
// priv, re-signed with it (see model.Reroot), and the admin keys that lose
// access.
func ResignForReroot(old *state.Replica, priv ed25519.PrivateKey) ([]state.Record, []string, error) {
	rep := state.NewReplica(priv.Public().(ed25519.PublicKey))
	carry, dropped := model.Reroot(old.Records(), old.ClusterID(), rep.ClusterID())
	for i := range carry {
		carry[i].Version = rep.Clock.Now()
		carry[i].Sign(priv)
	}
	if _, errs := rep.ApplyAll(carry); len(errs) > 0 {
		return nil, nil, fmt.Errorf("re-signed records rejected: %v", errs[0])
	}
	return carry, dropped, nil
}
