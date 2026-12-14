package adminops

import (
	"context"
	"strings"
	"time"

	"kvn/internal/model"
	"kvn/internal/policy"
	"kvn/internal/state"
)

// ParseExpiry accepts YYYY-MM-DD (00:00 UTC of that day) or RFC 3339; ""
// and "none" mean no expiry.
func ParseExpiry(s string) (*time.Time, error) {
	if s == "" || s == "none" {
		return nil, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return &t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, errorf(CodeBadRequest, "bad expiry %q (want YYYY-MM-DD or RFC 3339)", s)
	}
	t = t.UTC()
	return &t, nil
}

// Limits are the policy fields to set; nil fields are left as they are.
type Limits struct {
	// QuotaBytes per calendar month (UTC); 0: unlimited.
	QuotaBytes *uint64
	// ExpiresAt is when access ends; nil with ClearExpiry: never.
	ExpiresAt   *time.Time
	ClearExpiry bool
	// MaxDevices; 0: unlimited.
	MaxDevices *int
}

func (l Limits) set() bool {
	return l.QuotaBytes != nil || l.ExpiresAt != nil || l.ClearExpiry || l.MaxDevices != nil
}

func (l Limits) apply(p *model.Policy) error {
	if l.ExpiresAt != nil || l.ClearExpiry {
		p.ExpiresAt = nil
		if l.ExpiresAt != nil {
			t := l.ExpiresAt.UTC()
			p.ExpiresAt = &t
		}
	}
	if l.MaxDevices != nil {
		if *l.MaxDevices < 0 {
			return errorf(CodeBadRequest, "--max-devices must be >= 0")
		}
		p.MaxDevices = *l.MaxDevices
	}
	if l.QuotaBytes != nil {
		p.QuotaBytes = *l.QuotaBytes
		p.Period = model.PeriodMonth
	}
	return nil
}

// ClientResult identifies a client after a change.
type ClientResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ClientAdd creates a client, with its own policy record if any limit is
// set.
func (a *Admin) ClientAdd(ctx context.Context, name string, limits Limits) (*ClientResult, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errorf(CodeBadRequest, "client add NAME [--quota ..] [--expires ..] [--max-devices ..]")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	clientID := model.NewID("c")
	var recs []state.Record
	pol := model.Policy{Name: name}
	if err := limits.apply(&pol); err != nil {
		return nil, err
	}
	client := model.Client{Name: name, Status: model.ClientActive}
	if limits.set() {
		// Each client gets its own policy record so limits can be
		// changed per client.
		pid := "p-" + strings.TrimPrefix(clientID, "c-")
		rec, err := c.sign(model.KindPolicy, pid, pol, false)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
		client.PolicyID = pid
	}
	rec, err := c.sign(model.KindClient, clientID, client, false)
	if err != nil {
		return nil, err
	}
	recs = append(recs, rec)
	if err := c.commit(ctx, recs...); err != nil {
		return nil, err
	}
	return &ClientResult{ID: clientID, Name: name, Status: client.Status}, nil
}

// ClientSet changes a client's limits.
func (a *Admin) ClientSet(ctx context.Context, ref string, limits Limits) (*ClientResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	v := c.view()
	cid, client, err := findClient(v, ref)
	if err != nil {
		return nil, err
	}
	pol := model.Policy{Name: client.Name}
	pid := client.PolicyID
	if pid != "" {
		if p, ok := v.Policies[pid]; ok {
			pol = *p
		}
	} else {
		pid = "p-" + strings.TrimPrefix(cid, "c-")
	}
	if err := limits.apply(&pol); err != nil {
		return nil, err
	}
	if !limits.set() {
		return nil, errorf(CodeBadRequest, "client set: nothing to change")
	}
	var recs []state.Record
	rec, err := c.sign(model.KindPolicy, pid, pol, false)
	if err != nil {
		return nil, err
	}
	recs = append(recs, rec)
	if client.PolicyID != pid {
		nc := *client
		nc.PolicyID = pid
		rec, err := c.sign(model.KindClient, cid, nc, false)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}
	if err := c.commit(ctx, recs...); err != nil {
		return nil, err
	}
	return &ClientResult{ID: cid, Name: client.Name, Status: client.Status}, nil
}

// Client status actions.
const (
	ActionPause  = "pause"
	ActionResume = "resume"
	ActionRevoke = "revoke"
)

// ClientSetStatus pauses, resumes or revokes a client. Revocation is
// permanent.
func (a *Admin) ClientSetStatus(ctx context.Context, ref, action string) (*ClientResult, error) {
	want, ok := map[string]string{ActionPause: model.ClientPaused, ActionResume: model.ClientActive, ActionRevoke: model.ClientRevoked}[action]
	if !ok {
		return nil, errorf(CodeBadRequest, "unknown client action %q", action)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	cid, client, err := findClient(c.view(), ref)
	if err != nil {
		return nil, err
	}
	if client.Status == model.ClientRevoked && want != model.ClientRevoked {
		return nil, errorf(CodeClientRevoked, "client is revoked; revocation is permanent, create a new client")
	}
	nc := *client
	nc.Status = want
	rec, err := c.sign(model.KindClient, cid, nc, false)
	if err != nil {
		return nil, err
	}
	if err := c.commit(ctx, rec); err != nil {
		return nil, err
	}
	return &ClientResult{ID: cid, Name: client.Name, Status: want}, nil
}

// ClientInfo is a client with its limits and this month's traffic.
type ClientInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Devices int    `json:"devices"`
	// MaxDevices, QuotaBytes: 0 is unlimited.
	MaxDevices int        `json:"max_devices"`
	QuotaBytes uint64     `json:"quota_bytes"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// PolicyMissing: the client's policy record is missing, so access is
	// closed.
	PolicyMissing bool `json:"policy_missing,omitempty"`
	// UsedBytes in Period (YYYY-MM, UTC), all devices on reachable servers.
	UsedBytes uint64 `json:"used_bytes"`
	Period    string `json:"period"`
}

// ClientList lists clients with their usage this month (syncs with the
// servers).
func (a *Admin) ClientList(ctx context.Context) ([]ClientInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.open(ctx, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	v := c.view()
	usage := c.usage(ctx)
	period := model.Period(time.Now())
	out := []ClientInfo{}
	for _, id := range sortedKeys(v.Clients) {
		cl := v.Clients[id]
		ci := ClientInfo{ID: id, Name: cl.Name, Status: cl.Status, Devices: len(v.ClientDevices(id)), Period: period,
			UsedBytes: policy.ClientUsage(v, usage, id, period)}
		if p, ok := v.PolicyOf(cl); !ok {
			ci.PolicyMissing = true
		} else {
			ci.QuotaBytes, ci.ExpiresAt, ci.MaxDevices = p.QuotaBytes, p.ExpiresAt, p.MaxDevices
		}
		out = append(out, ci)
	}
	return out, nil
}
