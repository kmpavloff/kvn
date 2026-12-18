package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"golang.org/x/crypto/ssh"

	"kvn/internal/adminlink"
	"kvn/internal/model"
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
	// Servers counts the home's servers and the other live nodes of the
	// records (a home that reaches the nodes only inside VLESS has nodes,
	// not servers it logs in to).
	Servers int `json:"servers"`
	Clients int `json:"clients"`
	Devices int `json:"devices"`
	// SSH: the home has an SSH key to log in to servers (not a second
	// admin device without server login).
	SSH bool `json:"ssh"`
	// Recovery is set in a home made by a root recovery: it can take more
	// servers of the old cluster (Recover again).
	Recovery *RecoveryInfo `json:"recovery,omitempty"`
	// Join is set while this device waits to become an admin
	// (AdminJoin, AdminJoinWait); the home is not initialized then.
	Join *JoinInfo `json:"join,omitempty"`
}

// RecoveryInfo is what is left of a root recovery, from the local state.
type RecoveryInfo struct {
	OldClusterID string `json:"old_cluster_id"`
	// Unrecovered names the nodes of the records this home cannot log in
	// to: not moved to the new root yet (or lost, until they are removed).
	Unrecovered []string `json:"unrecovered"`
}

// CreateCluster creates the admin key, the cluster SSH key and the
// cluster (kvn init).
func (a *Admin) CreateCluster(ctx context.Context, name string) (*ClusterInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return nil, errorf(CodeBusy, "a root recovery into this home is running")
	}
	if a.Home.JoinPending() && !a.Home.Initialized() {
		return nil, errorf(CodeBusy, "this device is joining a network as an admin; cancel that first")
	}
	if _, err := a.Home.Init(name); err != nil {
		return nil, err
	}
	return a.clusterInfo()
}

// ClusterRename gives the network a new name: a new version of the
// cluster settings record, signed by this home's admin key — the root key
// or a granted admin's, as for every cluster settings change (the trust
// rules make no difference between admins) — and delivered to the
// servers. The apps of the network take the name from that record with
// their next profile; this home's configuration follows at once. The
// name is 1-32 bytes of text without control or format characters and
// without spaces at the ends (adminlink.ValidName).
func (a *Admin) ClusterRename(ctx context.Context, name string) (*ClusterInfo, error) {
	if !adminlink.ValidName(name) {
		return nil, errorf(CodeBadRequest, "name must be 1-%d bytes of text without control characters or spaces at the ends", adminlink.MaxNameLen)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recovering {
		return nil, errorf(CodeBusy, "an operation on the admin data is running")
	}
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	cl := model.Cluster{}
	if v := c.view(); v.Cluster != nil {
		cl = *v.Cluster
	}
	if cl.Name != name {
		cl.Name = name
		rec, err := c.sign(model.KindCluster, c.rep.ClusterID(), cl, false)
		if err != nil {
			return nil, err
		}
		// The configuration first: a commit that reaches no server keeps
		// the record locally (not_delivered) and sends it later.
		if err := a.Home.SetClusterName(name); err != nil {
			return nil, err
		}
		if err := c.commit(ctx, rec); err != nil {
			return nil, err
		}
	} else if err := a.Home.SetClusterName(name); err != nil {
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
		info := &ClusterInfo{}
		if a.Home.JoinPending() {
			j, err := a.joinInfo()
			if err != nil {
				return nil, err
			}
			info.Join = j
		}
		return info, nil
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
	servers, err := a.serverList(rep)
	if err != nil {
		return nil, err
	}
	v, _ := model.NewView(rep)
	me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
	name := cfg.ClusterName
	if v.ClusterName != "" {
		name = v.ClusterName
	}
	info := &ClusterInfo{Initialized: true, Name: name, ID: cfg.ClusterID, AdminKey: me, Root: me == cfg.ClusterID,
		Servers: len(servers) + len(unmanagedNodes(v, servers)), Clients: len(v.Clients), Devices: len(v.Devices),
		SSH: a.Home.HasClusterSSH()}
	var st struct {
		OldClusterID string `json:"old_cluster_id"`
	}
	switch err := a.Home.RecoveryState(&st); {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		// A damaged recovery state is reported, not hidden.
		return nil, err
	case err == nil && st.OldClusterID != "":
		info.Recovery = &RecoveryInfo{OldClusterID: st.OldClusterID, Unrecovered: []string{}}
		for _, id := range unmanagedNodes(v, servers) {
			info.Recovery.Unrecovered = append(info.Recovery.Unrecovered, v.Nodes[id].Name)
		}
	}
	return info, nil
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
