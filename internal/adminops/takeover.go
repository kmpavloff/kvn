package adminops

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// "Become the main device" (docs/ADMINS.md, 5.2): a co-owner (a second
// admin device with server login) whose main device is lost moves the
// servers to a new root key made here, logging in with its own SSH key,
// the servers' addresses and host keys taken from the records (server_ssh,
// no trust on first use). It is a root recovery (Recover) run into a new
// home next to this one (<home>.takeover), with this home's records as the
// old cluster's; the servers it cannot log in to stay in the old cluster
// (Failed, Others). When it is done, this home is set aside and the new
// one takes its place. An interrupted takeover is continued by running it
// again (the new home keeps its keys and state, as a recovery does).

// CodeNotAdmin: cluster.takeover on a device that is not a second admin
// device of a network (no network, or it holds the root key already).
const CodeNotAdmin = "not_admin"

func (a *Admin) takeoverHome() *admin.Home {
	return &admin.Home{Dir: filepath.Clean(a.Home.Dir) + ".takeover", Secrets: a.Home.Secrets, Data: a.Home.Data}
}

// Takeover makes this device the main device of its network (see the
// comment at the top); the previous home is renamed to aside.
func (a *Admin) Takeover(ctx context.Context, aside string) (*RecoverResult, error) {
	tmp := a.takeoverHome()
	a.mu.Lock()
	err := a.takeoverCheck(tmp)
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
	if !a.Home.Initialized() {
		// An earlier takeover moved the servers and made the new home,
		// and stopped before it took this one's place.
		if err := a.swapIn(ctx, tmp, ""); err != nil {
			return nil, err
		}
		return a.recoveredResult()
	}

	// 1. The latest records: a sync with every node it reaches (a node
	// that refuses this device's key, e.g. revoked by whoever holds the
	// lost device, is no reason to stop: the servers are moved over SSH).
	a.mu.Lock()
	if c, err := a.open(ctx, true); err == nil {
		c.Close()
	} else {
		logf(ctx, "warning: %v; going on with the records this device holds", err)
	}
	rep, err := a.Home.Replica()
	var servers []admin.Server
	if err == nil {
		servers, err = a.serverList(rep)
	}
	var signer ssh.Signer
	if err == nil {
		signer, _, err = a.Home.ClusterSSH()
	}
	var root ed25519.PublicKey
	if err == nil {
		root, err = a.Home.RootKey()
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}

	// 2. Every server it can log in to, with the pinned host key.
	var hosts []RecoverHost
	for _, s := range sshServers(servers) {
		hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
		if err != nil {
			logf(ctx, "warning: %s: bad host key in the records; left out", s.Name)
			continue
		}
		hosts = append(hosts, RecoverHost{Name: s.Name, LoginRequest: LoginRequest{Host: s.Host, Port: s.SSHPort, User: "root",
			LoginKeys: []ssh.Signer{signer}, HostKeyFingerprint: sshx.Fingerprint(hk)}})
	}
	if len(hosts) == 0 {
		return nil, errorf(CodeNoServers, "the records name no server this device can log in to")
	}
	logf(ctx, "taking over as the main device: moving %d server(s) to a new root key", len(hosts))

	// 3. The recovery, into the new home.
	t := &Admin{Home: tmp, Login: a.Login, Platform: a.Platform, Tunnel: a.Tunnel, Connect: a.Connect, SSHConnect: a.SSHConnect,
		VLESSTimeout: a.VLESSTimeout}
	res, err := t.Recover(ctx, RecoverRequest{Hosts: hosts, SkipFailed: true, OldRootKey: root, Records: rep.Records()})
	if err != nil {
		var st recoveryState
		if !tmp.Initialized() && errors.Is(tmp.RecoveryState(&st), os.ErrNotExist) {
			// Nothing moved and nothing to continue: only unused new keys
			// (taken off the servers again).
			os.RemoveAll(tmp.Dir)
		} else {
			err = fmt.Errorf("%w (run it again to finish)", err)
		}
		return nil, err
	}

	// 4. The new home takes this one's place.
	if err := a.swapIn(ctx, tmp, aside); err != nil {
		return nil, err
	}
	for _, f := range res.Failed {
		logf(ctx, "  %s was not moved: %s", f.Name, f.Error)
	}
	return res, nil
}

// CheckTakeover tells, without the network, whether Takeover can start:
// not_admin, no_ssh_key, busy.
func (a *Admin) CheckTakeover() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.takeoverCheck(a.takeoverHome())
}

// takeoverCheck is CheckTakeover; the caller holds a.mu.
func (a *Admin) takeoverCheck(tmp *admin.Home) error {
	switch {
	case a.recovering || a.joining:
		return errorf(CodeBusy, "an operation on the admin data is running")
	case !a.Home.Initialized() && tmp.Initialized():
		return nil // done but not swapped in (Takeover finishes it)
	case !a.Home.Initialized():
		return errorf(CodeNotAdmin, "this device is not an admin of a network")
	}
	priv, err := a.Home.AdminKey()
	if err != nil {
		return err
	}
	cfg, err := a.Home.Config()
	if err != nil {
		return err
	}
	if string(state.KeyIDOf(priv.Public().(ed25519.PublicKey))) == cfg.ClusterID {
		return errorf(CodeNotAdmin, "this device holds the network's root key already: it is the main device")
	}
	if !a.Home.HasClusterSSH() {
		return errorf(CodeNoSSHKey, "this device was added without server login: it cannot take over as the main device; the servers' root passwords (or the hoster's console) are the way left (root recovery)")
	}
	return nil
}

// swapIn sets this home aside (if aside is set) and puts the new home tmp
// in its place.
func (a *Admin) swapIn(ctx context.Context, tmp *admin.Home, aside string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if aside != "" {
		if err := os.Rename(a.Home.Dir, aside); err != nil {
			return fmt.Errorf("the servers moved to the new root key, whose home is %s, but this home could not be set aside: %w", tmp.Dir, err)
		}
		logf(ctx, "the previous admin data of this device was set aside as %s", filepath.Base(aside))
	}
	if err := os.Rename(tmp.Dir, a.Home.Dir); err != nil {
		return fmt.Errorf("the servers moved to the new root key, but its home %s could not take the place of %s: %w", tmp.Dir, a.Home.Dir, err)
	}
	return nil
}

// recoveredResult describes this home after a takeover finished late.
func (a *Admin) recoveredResult() (*RecoverResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	info, err := a.clusterInfo()
	if err != nil {
		return nil, err
	}
	res := &RecoverResult{ClusterID: info.ID, ClusterName: info.Name, RemovedSSHKeys: -1, Servers: []RecoveredServer{}, Others: []string{}}
	if info.Recovery != nil {
		res.OldClusterID = info.Recovery.OldClusterID
		res.Others = info.Recovery.Unrecovered
		res.OtherServers = len(res.Others)
	}
	servers, err := a.Home.Servers()
	if err != nil {
		return nil, err
	}
	for _, s := range servers {
		res.Servers = append(res.Servers, RecoveredServer{Name: s.Name, Host: s.Host, NodeID: s.NodeID, Already: true})
	}
	if len(res.Servers) > 0 {
		res.Server, res.NodeID = res.Servers[0].Name, res.Servers[0].NodeID
	}
	return res, nil
}
