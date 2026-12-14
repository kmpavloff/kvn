package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"

	"golang.org/x/crypto/ssh"

	"kvn/internal/adminops"
	"kvn/internal/model"
	"kvn/internal/provision"
)

// Admin keys and root recovery (docs/ARCHITECTURE.md, 4.2 and 5.5).

// cmdAdminRecover makes a fresh admin home through root access to a
// server after every admin key is lost: it moves the server to a new root
// key generated here (a new cluster ID), re-signing the server's records
// with it. Devices keep working; old admin keys lose all power over it.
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
	// Refuse an initialized home before asking for a password.
	if e.home.Initialized() {
		_, _, _, err := e.home.PrepareRecovery()
		return err
	}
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
		var err error
		if password, err = readPassword(e, *user, *pwStdin); err != nil {
			return err
		}
	}
	res, err := e.ops.Recover(ctx, adminops.RecoverRequest{
		LoginRequest: adminops.LoginRequest{Host: *host, Port: *port, User: *user, Password: password,
			LoginKeys: loginKeys, HostKeyFingerprint: *hostKeyFP},
		Name:           *name,
		KeepOldSSHKeys: *keepOld,
	})
	password = ""
	if err != nil {
		if errors.Is(err, provision.ErrRootLoginRejected) {
			return fmt.Errorf("%w\nIf the server has a user with sudo rights, pass it with --user NAME.", err)
		}
		return err
	}
	e.logf("admin home %s recovered: server %s now belongs to a NEW cluster %q, id %s", e.home.Dir, res.Server, res.ClusterName, res.ClusterID)
	if res.OldClusterID != res.ClusterID {
		e.logf("old cluster id: %s; the old root key and every old admin key have no power over this server any more", res.OldClusterID)
	}
	if res.OtherServers > 0 {
		e.logf("the old cluster lists %d other server(s); they stay in the old cluster until each is recovered the same way", res.OtherServers)
	}
	fmt.Fprintln(e.out, res.ClusterID)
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
	list, err := e.ops.AdminList(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tROLE\tSTATUS\t")
	for _, a := range list {
		role, status, mark := "admin", "active", ""
		if a.Root {
			role = "root"
		}
		if a.Revoked {
			status = "revoked"
		}
		if a.Self {
			mark = "<- this home"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.ID, role, status, mark)
	}
	return tw.Flush()
}

func cmdAdminRevoke(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "admin revoke")
	discard := fs.Bool("discard", false, "drop what the key signed instead of re-signing it (e.g. the key was stolen)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("admin revoke KEY [--discard]")
	}
	res, err := e.ops.AdminRevoke(ctx, pos[0], *discard)
	if err != nil {
		return err
	}
	if *discard {
		e.logf("admin key %s revoked; the %d record(s) it signed are gone from every server", res.Key, len(res.Records))
	} else {
		e.logf("admin key %s revoked; the %d record(s) it signed are now signed by the root key", res.Key, len(res.Records))
	}
	return nil
}
