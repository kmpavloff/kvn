package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/sshx"
	"kvn/internal/state"
)

// session is an SSH connection to a server with an agent API client
// tunnelled through it.
type session struct {
	srv admin.Server
	ssh *sshx.Client
	api *agentapi.Client
}

func (s *session) Close() { s.ssh.Close() }

func (e *env) connect(ctx context.Context, srv admin.Server) (*session, error) {
	signer, _, err := e.home.ClusterSSH()
	if err != nil {
		return nil, err
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(srv.HostKey))
	if err != nil {
		return nil, fmt.Errorf("%s: bad pinned host key: %w", srv.Name, err)
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := sshx.Dial(dctx, sshx.Target{Host: srv.Host, Port: srv.SSHPort, User: "root"},
		[]ssh.AuthMethod{ssh.PublicKeys(signer)}, ssh.FixedHostKey(hk))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", srv.Name, err)
	}
	return &session{srv: srv, ssh: c, api: agentapi.NewClient("", c.DialContext)}, nil
}

// cluster is the admin's working state for one command.
type cluster struct {
	e        *env
	priv     ed25519.PrivateKey
	rep      *state.Replica
	servers  []admin.Server
	sessions []*session
}

// open loads the local state and, if online, connects to every server and
// syncs records both ways.
func (e *env) open(ctx context.Context, online bool) (*cluster, error) {
	priv, err := e.home.AdminKey()
	if err != nil {
		return nil, err
	}
	rep, err := e.home.Replica()
	if err != nil {
		return nil, err
	}
	servers, err := e.home.Servers()
	if err != nil {
		return nil, err
	}
	c := &cluster{e: e, priv: priv, rep: rep, servers: servers}
	if !online {
		return c, nil
	}
	for _, srv := range servers {
		s, err := e.connect(ctx, srv)
		if err != nil {
			e.logf("warning: %v", err)
			continue
		}
		if err := c.sync(ctx, s); err != nil {
			e.logf("warning: %s: sync: %v", srv.Name, err)
			s.Close()
			continue
		}
		c.sessions = append(c.sessions, s)
	}
	if err := e.home.SaveReplica(rep); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *cluster) Close() {
	for _, s := range c.sessions {
		s.Close()
	}
}

// sync pulls records the local copy lacks and pushes those the node lacks.
func (c *cluster) sync(ctx context.Context, s *session) error {
	resp, err := s.api.Sync(ctx, agentapi.SyncRequest{Digest: c.rep.Digest()})
	if err != nil {
		return err
	}
	if _, errs := c.rep.ApplyAll(resp.Missing); len(errs) > 0 {
		return fmt.Errorf("node sent records that fail verification: %v", errs[0])
	}
	push := c.rep.Missing(resp.Digest)
	if len(push) == 0 {
		return nil
	}
	ar, err := s.api.Apply(ctx, agentapi.ApplyRequest{Records: push})
	if err != nil {
		return err
	}
	for _, r := range ar.Rejected {
		c.e.logf("warning: %s rejected %s/%s: %s", s.srv.Name, r.Kind, r.ID, r.Error)
	}
	return nil
}

// view decodes the local records.
func (c *cluster) view() *model.View {
	v, errs := model.NewView(c.rep)
	for _, err := range errs {
		c.e.logf("warning: %v", err)
	}
	return v
}

// sign creates and locally applies a record.
func (c *cluster) sign(kind, id string, payload any, deleted bool) (state.Record, error) {
	return admin.Sign(c.rep, c.priv, kind, id, payload, deleted)
}

// commit saves the local copy and delivers records to every connected
// server. It fails if a server rejects a record or no server got them.
func (c *cluster) commit(ctx context.Context, recs ...state.Record) error {
	if err := c.e.home.SaveReplica(c.rep); err != nil {
		return err
	}
	if len(c.servers) == 0 {
		c.e.logf("no servers yet; saved locally, will be sent on \"server add\"")
		return nil
	}
	delivered := 0
	var rejected []string
	for _, s := range c.sessions {
		resp, err := s.api.Apply(ctx, agentapi.ApplyRequest{Records: recs})
		if err != nil {
			c.e.logf("warning: %s: %v", s.srv.Name, err)
			continue
		}
		for _, r := range resp.Rejected {
			rejected = append(rejected, fmt.Sprintf("%s: %s/%s: %s", s.srv.Name, r.Kind, r.ID, r.Error))
		}
		if len(resp.Rejected) == 0 {
			delivered++
		}
	}
	c.e.logf("delivered to %d of %d servers", delivered, len(c.servers))
	if len(rejected) > 0 {
		return errors.New("rejected: " + strings.Join(rejected, "; "))
	}
	if delivered == 0 {
		return errors.New("no server received the change; it is saved locally and will be sent on the next command")
	}
	return nil
}

// findClient resolves a client by ID or unique name.
func findClient(v *model.View, ref string) (string, *model.Client, error) {
	if c, ok := v.Clients[ref]; ok {
		return ref, c, nil
	}
	var id string
	for cid, c := range v.Clients {
		if c.Name == ref {
			if id != "" {
				return "", nil, fmt.Errorf("client name %q is ambiguous; use the ID", ref)
			}
			id = cid
		}
	}
	if id == "" {
		return "", nil, fmt.Errorf("no client %q", ref)
	}
	return id, v.Clients[id], nil
}

func findDevice(v *model.View, ref string) (string, *model.Device, error) {
	if d, ok := v.Devices[ref]; ok {
		return ref, d, nil
	}
	var id string
	for did, d := range v.Devices {
		if d.Name == ref {
			if id != "" {
				return "", nil, fmt.Errorf("device name %q is ambiguous; use the ID", ref)
			}
			id = did
		}
	}
	if id == "" {
		return "", nil, fmt.Errorf("no device %q", ref)
	}
	return id, v.Devices[id], nil
}
