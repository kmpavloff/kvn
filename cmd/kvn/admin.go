package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// Admin keys and root recovery (docs/ARCHITECTURE.md, 4.2 and 5.5).

// cmdAdminRecover makes a fresh admin home for an existing cluster
// through root access to one of its nodes: the node adds a new admin key,
// vouched for by its own (admin-certified) key.
func cmdAdminRecover(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin recover")
	host := fs.String("host", "", "server IP or hostname (required)")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "root", "SSH login user: root, or a user with sudo rights")
	identity := fs.String("identity", "", "SSH private key file for the login (e.g. a key the hoster installed)")
	pwStdin := fs.Bool("password-stdin", false, "read the SSH password (also used for sudo) from the first line of stdin")
	hostKeyFP := fs.String("host-key", "", "expected SSH host key fingerprint (SHA256:...); default: trust on first use")
	name := fs.String("name", "", "name for the server in this home (default: its name in the cluster)")
	keepOld := fs.Bool("keep-old-ssh-keys", false, "keep other kvn cluster SSH keys (e.g. the lost one) authorized for root on the server")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if *host == "" {
		return usageError("admin recover: --host is required")
	}
	if *name != "" && !model.ValidID(*name) {
		return usageError("admin recover: name may contain only letters, digits, '.', '_' and '-'")
	}
	priv, signer, authorized, err := e.home.PrepareRecovery()
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	adminID := state.KeyIDOf(pub)
	var loginKeys []ssh.Signer
	if *identity != "" {
		k, err := loadLoginKey(*identity)
		if err != nil {
			return err
		}
		loginKeys = append(loginKeys, k)
	}
	password := ""
	if *pwStdin || *identity == "" {
		if password, err = readPassword(e, *user, *pwStdin); err != nil {
			return err
		}
	}
	var mu sync.Mutex
	var pinned ssh.PublicKey
	hostKey := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()
		if pinned != nil {
			if !bytes.Equal(pinned.Marshal(), key.Marshal()) {
				return fmt.Errorf("host key changed during the session: got %s, expected %s", sshx.Fingerprint(key), sshx.Fingerprint(pinned))
			}
			return nil
		}
		fp := sshx.Fingerprint(key)
		if *hostKeyFP != "" && fp != *hostKeyFP {
			return fmt.Errorf("host key fingerprint %s does not match --host-key %s", fp, *hostKeyFP)
		}
		if *hostKeyFP == "" {
			e.logf("trusting host key %s on first use", fp)
		}
		pinned = key
		return nil
	}
	c, err := provision.Login(ctx, provision.Config{
		Target:        sshx.Target{Host: *host, Port: *port, User: *user},
		Password:      password,
		LoginKeys:     loginKeys,
		ClusterKey:    signer,
		AuthorizedKey: authorized,
		HostKey:       hostKey,
		Progress:      func(ev provision.Event) { printEvent(e, ev) },
	})
	password = ""
	if err != nil {
		if errors.Is(err, provision.ErrRootLoginRejected) {
			return fmt.Errorf("%w\nIf the server has a user with sudo rights, pass it with --user NAME.", err)
		}
		return err
	}
	defer c.Close()

	e.logf("[..] Add admin key %s through the node", adminID)
	rec, err := provision.RecoverAdmin(ctx, c, pub)
	if err != nil {
		// Do not leave the new cluster key behind on a refused recovery.
		if uerr := provision.UnauthorizeKey(ctx, c, authorized); uerr != nil {
			e.logf("warning: could not remove the new cluster SSH key from the server: %v", uerr)
		}
		if errors.Is(err, model.ErrRootRecoveryDisabled) {
			return fmt.Errorf("%w\nRecovery through root was turned off with \"kvn admin root-recovery disable\"; "+
				"only an existing admin key can turn it back on.", err)
		}
		return err
	}
	if len(rec.RootKey) != ed25519.PublicKeySize || string(state.KeyIDOf(rec.RootKey)) != rec.ClusterID || rec.AdminID != string(adminID) {
		return errors.New("node returned an inconsistent recovery result")
	}
	e.logf("[ok] Add admin key: vouched for by node %s of cluster %s", rec.NodeID, rec.ClusterID)

	// Pull every record and verify them with the cluster root key.
	rep := admin.NewReplica(rec.RootKey)
	api := agentapi.NewClient("", c.DialContext)
	sr, err := api.Sync(ctx, agentapi.SyncRequest{Digest: rep.Digest()})
	if err != nil {
		return fmt.Errorf("sync records: %w", err)
	}
	if _, errs := rep.ApplyAll(sr.Missing); len(errs) > 0 {
		for _, err := range errs {
			e.logf("warning: node record rejected: %v", err)
		}
	}
	if a, ok := rep.Get(state.KindAdmin, string(adminID)); !ok || a.Deleted {
		return errors.New("the node did not keep the new admin key; nothing was saved")
	}

	if !*keepOld {
		n, err := provision.RemoveOtherClusterKeys(ctx, c, authorized)
		if err != nil {
			return fmt.Errorf("remove old cluster SSH keys: %w", err)
		}
		e.logf("[ok] Removed %d old kvn cluster SSH key(s) from root's authorized_keys on this server", n)
	}

	v, _ := model.NewView(rep)
	srvName := *name
	if n, ok := v.Nodes[rec.NodeID]; ok && srvName == "" && model.ValidID(n.Name) {
		srvName = n.Name
	}
	if srvName == "" {
		srvName = *host
	}
	clusterName := v.ClusterName
	if clusterName == "" {
		clusterName = "kvn"
	}
	srv := admin.Server{
		Name:    srvName,
		Host:    *host,
		SSHPort: *port,
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pinned))),
		NodeID:  rec.NodeID,
	}
	cfg := admin.Config{ClusterName: clusterName, ClusterID: rec.ClusterID, RootKey: rec.RootKey}
	if err := e.home.CompleteRecovery(cfg, []admin.Server{srv}, rep); err != nil {
		return err
	}
	e.logf("admin home %s recovered: cluster %q (%s), admin key %s, server %s", e.home.Dir, clusterName, rec.ClusterID, adminID, srvName)
	others := 0
	for id := range v.Nodes {
		if id != rec.NodeID {
			others++
		}
	}
	if others > 0 {
		e.logf("the cluster has %d other server(s); add each with \"kvn server add --host ...\" (root access needed) to manage it from this home", others)
	}
	e.logf("note: the cluster root key %s (made by \"kvn init\") cannot be revoked: whoever has the lost device\n"+
		"may still sign changes with it if it held that key. Only a new cluster fully excludes it.", rec.ClusterID)
	for _, a := range model.Admins(rep) {
		if !a.Root && !a.Revoked && a.ID != string(adminID) {
			e.logf("note: admin key %s is still active; if it was on the lost device, run \"kvn admin revoke %s\"", a.ID, a.ID)
		}
	}
	fmt.Fprintln(e.out, adminID)
	return nil
}

// loadLoginKey reads an unencrypted SSH private key.
func loadLoginKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ssh.ParsePrivateKey(b)
	var pm *ssh.PassphraseMissingError
	if errors.As(err, &pm) {
		return nil, fmt.Errorf("%s is encrypted; use an unencrypted copy of the key", path)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

func cmdAdminList(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin list")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	me := string(state.KeyIDOf(c.priv.Public().(ed25519.PublicKey)))
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tROLE\tSTATUS\tADDED BY\t")
	for _, a := range model.Admins(c.rep) {
		role, status, by := "admin", "active", a.AddedBy
		switch {
		case a.Root:
			role, by = "root (cannot be revoked)", "-"
		case a.VouchedBy != "":
			role, by = "admin (root recovery)", "node "+a.VouchedBy
		}
		if a.Revoked {
			status = "revoked"
		}
		mark := ""
		if a.ID == me {
			mark = "<- this home"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.ID, role, status, by, mark)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	set, err := model.ClusterSettings(c.rep.Get, c.rep.ClusterID())
	if err != nil {
		return err
	}
	rr := "enabled (root on any server can add an admin key)"
	if set.RootRecoveryDisabled {
		rr = "disabled"
	}
	fmt.Fprintf(e.out, "root recovery: %s\n", rr)
	return nil
}

func cmdAdminRevoke(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin revoke")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("admin revoke KEY")
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	id := pos[0]
	if id == c.rep.ClusterID() {
		return errors.New("that is the cluster root key: it is the cluster's trust anchor (the cluster ID is derived from it) and cannot be revoked; " +
			"a cluster whose root key is in the wrong hands has to be recreated")
	}
	if id == string(state.KeyIDOf(c.priv.Public().(ed25519.PublicKey))) {
		return errors.New("that is this home's own key; revoke it from another admin home")
	}
	cur, ok := c.rep.Get(state.KindAdmin, id)
	if !ok {
		return fmt.Errorf("no admin key %s", id)
	}
	if cur.Deleted {
		return fmt.Errorf("admin key %s is already revoked", id)
	}
	rec, err := admin.SignRaw(c.rep, c.priv, state.KindAdmin, id, cur.Payload[:ed25519.PublicKeySize], true)
	if err != nil {
		return err
	}
	if err := c.commit(ctx, rec); err != nil {
		return err
	}
	e.logf("admin key %s revoked", id)
	return nil
}

func cmdAdminRootRecovery(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin root-recovery")
	drop := fs.Bool("drop-recovered", false, "on disable: also revoke admin keys that were added through root recovery")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || (pos[0] != "enable" && pos[0] != "disable") {
		return usageError("admin root-recovery enable|disable [--drop-recovered]")
	}
	disable := pos[0] == "disable"
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	cur, err := model.ClusterSettings(c.rep.Get, c.rep.ClusterID())
	if err != nil {
		return err
	}
	set := *cur
	if set.Name == "" {
		cfg, err := e.home.Config()
		if err != nil {
			return err
		}
		set.Name = cfg.ClusterName
	}
	set.RootRecoveryDisabled = disable
	var recs []state.Record
	if disable && *drop {
		var err error
		if recs, err = c.revokeVouched(func(model.AdminInfo) bool { return true }); err != nil {
			return err
		}
	}
	// Every replica re-checks admins added through recovery against the
	// current setting; listing them keeps them valid on all replicas.
	set.RecoveredAdmins = model.RecoveredAdmins(c.rep)
	if len(set.RecoveredAdmins) > 0 {
		e.logf("keeping admin keys added through root recovery: %s", strings.Join(set.RecoveredAdmins, ", "))
	}
	rec, err := c.sign(model.KindCluster, c.rep.ClusterID(), set, false)
	if err != nil {
		return err
	}
	recs = append(recs, rec)
	if err := c.commit(ctx, recs...); err != nil {
		return err
	}
	if disable {
		e.logf("root recovery disabled: servers no longer accept admin keys added through root access")
	} else {
		e.logf("root recovery enabled: root on any server can add an admin key")
	}
	return nil
}

// revokeVouched revokes the live admin keys added through root recovery
// that match, except this home's own key. It signs and applies the
// tombstones and returns them.
func (c *cluster) revokeVouched(match func(model.AdminInfo) bool) ([]state.Record, error) {
	me := string(state.KeyIDOf(c.priv.Public().(ed25519.PublicKey)))
	var recs []state.Record
	for _, a := range model.Admins(c.rep) {
		if a.VouchedBy == "" || a.Revoked || !match(a) {
			continue
		}
		if a.ID == me {
			c.e.logf("not revoking admin key %s (added through node %s): it is this home's own key", a.ID, a.VouchedBy)
			continue
		}
		cur, _ := c.rep.Get(state.KindAdmin, a.ID)
		rec, err := admin.SignRaw(c.rep, c.priv, state.KindAdmin, a.ID, cur.Payload[:ed25519.PublicKeySize], true)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
		c.e.logf("revoking admin key %s (added through node %s)", a.ID, a.VouchedBy)
	}
	return recs, nil
}

// handleVouched prepares the removal of a node: admins it vouched for
// are revoked (revoke) or kept by listing all live recovered admins in
// the cluster record. It returns the records to commit with the node's
// tombstone (none if the node vouched for nobody).
func (c *cluster) handleVouched(nodeID string, revoke bool) ([]state.Record, error) {
	byNode := func(a model.AdminInfo) bool { return a.VouchedBy == nodeID }
	var mine []string
	for _, a := range model.Admins(c.rep) {
		if byNode(a) && !a.Revoked {
			mine = append(mine, a.ID)
		}
	}
	if len(mine) == 0 {
		return nil, nil
	}
	var recs []state.Record
	if revoke {
		var err error
		if recs, err = c.revokeVouched(byNode); err != nil {
			return nil, err
		}
	}
	set, err := model.ClusterSettings(c.rep.Get, c.rep.ClusterID())
	if err != nil {
		return nil, err
	}
	s := *set
	if s.Name == "" {
		cfg, err := c.e.home.Config()
		if err != nil {
			return nil, err
		}
		s.Name = cfg.ClusterName
	}
	s.RecoveredAdmins = model.RecoveredAdmins(c.rep)
	for _, id := range mine {
		if slices.Contains(s.RecoveredAdmins, id) {
			c.e.logf("keeping admin key %s, added through this server by root recovery (revoke with \"kvn admin revoke %s\", or remove with --revoke-vouched)", id, id)
		}
	}
	rec, err := c.sign(model.KindCluster, c.rep.ClusterID(), s, false)
	if err != nil {
		return nil, err
	}
	return append(recs, rec), nil
}
