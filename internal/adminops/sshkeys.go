package adminops

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/provision"
	"kvn/internal/state"
)

// Server login of the admins (docs/ADMINS.md, 4.3-4.5). Who may log in to
// the servers as root is in the records: the SSH key of an admin_info
// record the root key signed, for the root key itself and for every key
// with a live grant. Every operation of this home that logs in to a server
// over SSH makes root's authorized_keys there follow it (provision.
// SyncAdminKeys): the missing admin lines are added, the "kvn-admin-*"
// lines of keys that lost the permission are removed; lines that are not
// kvn's are never touched. How to reach a server over SSH (address, port,
// host key) is in the server_ssh records; a home with an SSH key adds the
// nodes it describes to its own server list.

// CodeNoSSHKey: the operation logs in to servers over SSH and this home
// has no SSH key (a second admin device without server login).
const CodeNoSSHKey = "no_ssh_key"

func errNoSSHKey(what string) error {
	return errorf(CodeNoSSHKey, "%s needs server login over SSH, and this device has none (it was added as an admin without server login)", what)
}

// requireSSH fails with no_ssh_key in an initialized home without an SSH
// key.
func (a *Admin) requireSSH(what string) error {
	if a.Home.Initialized() && !a.Home.HasClusterSSH() {
		return errNoSSHKey(what)
	}
	return nil
}

// sshLineComment is the comment of admin key id's line in authorized_keys:
// the root key's is its cluster SSH key.
func sshLineComment(rep *state.Replica, id string) string {
	if id == rep.ClusterID() {
		return admin.ClusterSSHComment(id)
	}
	return admin.AdminSSHComment(id)
}

// deviceSSHLine is the authorized_keys line of a new device's SSH key.
func deviceSSHLine(pub ed25519.PublicKey, id string) (string, error) {
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + admin.AdminSSHComment(id), nil
}

// adminSSHLines returns, by admin key ID, the authorized_keys line of each
// admin that may log in to the servers: the SSH key of the live admin_info
// record the root key signed, for the root key and for keys with a live
// grant, in kvn's form (provision.AdminKeyLine; a malformed one is
// skipped).
func adminSSHLines(rep *state.Replica) map[string]string {
	out := map[string]string{}
	root := state.KeyID(rep.ClusterID())
	for _, rec := range rep.List(model.KindAdminInfo) {
		if rec.Author != root || !rep.Granted(state.KeyID(rec.ID)) {
			continue
		}
		var d model.AdminDetails
		if json.Unmarshal(rec.Payload, &d) != nil || d.SSHKey == "" {
			continue
		}
		if line, err := provision.AdminKeyLine(d.SSHKey, sshLineComment(rep, rec.ID)); err == nil {
			out[rec.ID] = line
		}
	}
	return out
}

// wantedSSHLines is adminSSHLines as a sorted list.
func wantedSSHLines(rep *state.Replica) []string {
	m := adminSSHLines(rep)
	out := make([]string, 0, len(m))
	for _, l := range m {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// rootSSHInfo returns the admin_info record of the root key with its SSH
// key (the home's cluster SSH key), signed and applied, if the records do
// not say it yet: a second admin with server login adds the root's line to
// the servers it installs. The caller holds the root key.
func (c *cluster) rootSSHInfo() ([]state.Record, error) {
	_, line, err := c.a.Home.ClusterSSH()
	if err != nil {
		return nil, err
	}
	root := c.rep.ClusterID()
	want, err := provision.AdminKeyLine(strings.TrimSpace(string(line)), admin.ClusterSSHComment(root))
	if err != nil {
		return nil, fmt.Errorf("the cluster SSH key of this home: %w", err)
	}
	if adminSSHLines(c.rep)[root] == want {
		return nil, nil
	}
	d := model.AdminDetails{}
	if cur := adminInfos(c.rep)[root]; cur != nil {
		d = *cur
	} else {
		d.Platform = c.a.platform()
	}
	d.SSHKey = want
	rec, err := c.sign(model.KindAdminInfo, root, d, false)
	if err != nil {
		return nil, err
	}
	return []state.Record{rec}, nil
}

// serverSSHs decodes the live server_ssh records of live nodes, by node ID
// (any live admin's: the records hold only what an admin may write).
func serverSSHs(rep *state.Replica, v *model.View) map[string]model.ServerSSH {
	out := map[string]model.ServerSSH{}
	for _, rec := range rep.List(model.KindServerSSH) {
		if v.Nodes[rec.ID] == nil {
			continue
		}
		var s model.ServerSSH
		if json.Unmarshal(rec.Payload, &s) != nil || validServerSSH(s) != nil {
			continue
		}
		out[rec.ID] = s
	}
	return out
}

func validServerSSH(s model.ServerSSH) error {
	if s.Host == "" || len(s.Host) > 253 || strings.ContainsFunc(s.Host, func(r rune) bool { return r <= ' ' || r == '\'' || r == '"' || r >= 0x7f }) {
		return errors.New("bad host")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("bad port")
	}
	_, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	if err != nil || len(opts) > 0 || len(rest) > 0 {
		return errors.New("bad host key")
	}
	return nil
}

// serverList is the home's server list (servers.json) and, for a home with
// an SSH key, the live nodes of the records' server_ssh records it lacks
// (a server another admin installed). For a node in both, the home's own
// entry wins: it pinned that host key itself. A node named like one of the
// home's servers is listed by its node ID.
func (a *Admin) serverList(rep *state.Replica) ([]admin.Server, error) {
	servers, err := a.Home.Servers()
	if err != nil || rep == nil || !a.Home.HasClusterSSH() {
		return servers, err
	}
	v, _ := model.NewView(rep)
	have, names := map[string]bool{}, map[string]bool{}
	for _, s := range servers {
		have[s.NodeID], names[s.Name] = true, true
	}
	ss := serverSSHs(rep, v)
	for _, id := range sortedKeys(ss) {
		if have[id] {
			continue
		}
		s := ss[id]
		name := v.Nodes[id].Name
		if !model.ValidID(name) || names[name] {
			name = id
		}
		names[name] = true
		servers = append(servers, admin.Server{Name: name, Host: s.Host, SSHPort: s.Port, HostKey: strings.TrimSpace(s.HostKey), NodeID: id})
	}
	return servers, nil
}

// serverSSHRecords signs (and applies) the server_ssh records of the given
// servers that the records lack or describe otherwise.
func (c *cluster) serverSSHRecords(servers ...admin.Server) ([]state.Record, error) {
	v, _ := model.NewView(c.rep)
	cur := serverSSHs(c.rep, v)
	var out []state.Record
	for _, srv := range servers {
		if srv.Host == "" || v.Nodes[srv.NodeID] == nil {
			continue
		}
		s := model.ServerSSH{Host: srv.Host, Port: srv.SSHPort, HostKey: strings.TrimSpace(srv.HostKey)}
		if s.Port == 0 {
			s.Port = 22
		}
		if validServerSSH(s) != nil || cur[srv.NodeID] == s {
			continue
		}
		rec, err := c.sign(model.KindServerSSH, srv.NodeID, s, false)
		if err != nil {
			return out, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// deliver sends records to the connected servers, warnings only: they are
// saved and the next command's sync delivers them anyway.
func (c *cluster) deliver(ctx context.Context, recs []state.Record) {
	if len(recs) == 0 {
		return
	}
	if err := c.a.Home.SaveReplica(c.rep); err != nil {
		c.logf("warning: %v", err)
		return
	}
	for _, s := range c.sessions {
		resp, err := s.API.Apply(ctx, agentapi.ApplyRequest{Records: recs})
		if err != nil {
			c.logf("warning: %s: %v", s.Server.Name, err)
			continue
		}
		for _, r := range resp.Rejected {
			c.logf("warning: %s rejected %s/%s: %s", s.Server.Name, r.Kind, r.ID, r.Error)
		}
	}
}

// shellRunner is a Session's shell as provision's command runner.
type shellRunner func(ctx context.Context, cmd string) (string, error)

func (f shellRunner) Run(ctx context.Context, cmd string, stdin io.Reader) (string, error) {
	if stdin != nil {
		return "", errors.New("no input over this connection")
	}
	return f(ctx, cmd)
}

// shell opens a root shell on srv: over SSH (or the test's Connect).
func (a *Admin) shell(ctx context.Context, srv admin.Server) (*Session, error) {
	var s *Session
	var err error
	if a.Connect != nil {
		s, err = a.Connect(ctx, srv)
	} else {
		s, err = a.connectSSH(ctx, srv)
	}
	if err != nil {
		return nil, err
	}
	if s.Run == nil {
		s.Close()
		return nil, errors.New("no shell over this connection")
	}
	return s, nil
}

// syncKeys makes root's authorized_keys on s follow the records (see the
// comment at the top); current is the line of this home's SSH key.
func syncKeys(ctx context.Context, s *Session, current []byte, want []string) (added, removed int, err error) {
	return provision.SyncAdminKeys(ctx, shellRunner(s.Run), current, want)
}

// syncKeysOn logs in to each server over SSH at once and syncs its admin
// SSH keys with the records of rep, in the order of servers.
func (a *Admin) syncKeysOn(ctx context.Context, servers []admin.Server, rep *state.Replica) []SSHServerResult {
	out := make([]SSHServerResult, len(servers))
	_, current, err := a.Home.ClusterSSH()
	want := wantedSSHLines(rep)
	var wg sync.WaitGroup
	for i, srv := range servers {
		out[i].Server = srv.Name
		if err != nil {
			out[i].Error = err.Error()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := a.shell(ctx, srv)
			if err == nil {
				var add, rm int
				add, rm, err = syncKeys(ctx, s, current, want)
				s.Close()
				if err == nil {
					out[i].Added, out[i].Removed = add, rm
				}
			}
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			out[i].OK = true
		}()
	}
	wg.Wait()
	for _, r := range out {
		switch {
		case r.Error != "":
			logf(ctx, "warning: %s: admin SSH keys not updated: %s", r.Server, r.Error)
		case r.Added+r.Removed > 0:
			logf(ctx, "%s: admin SSH keys: %d added, %d removed", r.Server, r.Added, r.Removed)
		}
	}
	return out
}

// syncKeysAfter syncs the admin SSH keys of a server this operation has
// just installed, upgraded or is uninstalling; failures are warnings.
func (a *Admin) syncKeysAfter(ctx context.Context, srv admin.Server) {
	a.mu.Lock()
	rep, err := a.Home.Replica()
	a.mu.Unlock()
	if err != nil {
		logf(ctx, "warning: %s: admin SSH keys not updated: %v", srv.Name, err)
		return
	}
	a.syncKeysOn(ctx, []admin.Server{srv}, rep)
}
