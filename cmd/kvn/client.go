package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"kvn/internal/model"
	"kvn/internal/policy"
	"kvn/internal/state"
)

// parseSize parses "50GB", "1.5TiB", "1000000" (bytes). Decimal units are
// powers of 1000, binary (KiB, MiB, ...) powers of 1024. "0" means unlimited.
func parseSize(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	mult := map[string]float64{
		"": 1, "B": 1,
		"KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
		"KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40,
		"K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
	}
	i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	num, unit := s, ""
	if i >= 0 {
		num, unit = s[:i], strings.TrimSpace(s[i:])
	}
	m, ok := mult[unit]
	if !ok {
		return 0, fmt.Errorf("bad size unit %q", unit)
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return uint64(f * m), nil
}

// parseExpiry accepts YYYY-MM-DD (00:00 UTC of that day) or RFC 3339.
func parseExpiry(s string) (*time.Time, error) {
	if s == "" || s == "none" {
		return nil, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return &t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, fmt.Errorf("bad expiry %q (want YYYY-MM-DD or RFC 3339)", s)
	}
	t = t.UTC()
	return &t, nil
}

type limitFlags struct {
	quota, expires *string
	maxDevices     *int
}

func addLimitFlags(fs *flag.FlagSet) limitFlags {
	return limitFlags{
		quota:      fs.String("quota", "", "traffic quota per month, e.g. 50GB (0: unlimited)"),
		expires:    fs.String("expires", "", "access expires at YYYY-MM-DD (00:00 UTC) or RFC 3339 time (none: never)"),
		maxDevices: fs.Int("max-devices", -1, "maximum number of devices (0: unlimited)"),
	}
}

// apply updates p from the flags that were set; it reports whether any was.
func (l limitFlags) apply(fs *flag.FlagSet, p *model.Policy) (bool, error) {
	set := false
	var err error
	fs.Visit(func(f *flag.Flag) {
		if err != nil {
			return
		}
		switch f.Name {
		case "quota":
			set = true
			p.QuotaBytes, err = parseSize(*l.quota)
			p.Period = model.PeriodMonth
		case "expires":
			set = true
			p.ExpiresAt, err = parseExpiry(*l.expires)
		case "max-devices":
			set = true
			if *l.maxDevices < 0 {
				err = errors.New("--max-devices must be >= 0")
			}
			p.MaxDevices = *l.maxDevices
		}
	})
	return set, err
}

func cmdClientAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "client add")
	lf := addLimitFlags(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return usageError("client add NAME [--quota ..] [--expires ..] [--max-devices ..]")
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	clientID := model.NewID("c")
	var recs []state.Record
	pol := model.Policy{Name: pos[0]}
	set, err := lf.apply(fs, &pol)
	if err != nil {
		return usageError(err.Error())
	}
	client := model.Client{Name: pos[0], Status: model.ClientActive}
	if set {
		// Each client gets its own policy record so limits can be
		// changed per client.
		pid := "p-" + strings.TrimPrefix(clientID, "c-")
		rec, err := c.sign(model.KindPolicy, pid, pol, false)
		if err != nil {
			return err
		}
		recs = append(recs, rec)
		client.PolicyID = pid
	}
	rec, err := c.sign(model.KindClient, clientID, client, false)
	if err != nil {
		return err
	}
	recs = append(recs, rec)
	if err := c.commit(ctx, recs...); err != nil {
		return err
	}
	e.logf("client %q created", pos[0])
	fmt.Fprintln(e.out, clientID)
	return nil
}

func cmdClientSet(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "client set")
	lf := addLimitFlags(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("client set CLIENT [--quota ..] [--expires ..] [--max-devices ..]")
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	v := c.view()
	cid, client, err := findClient(v, pos[0])
	if err != nil {
		return err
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
	set, err := lf.apply(fs, &pol)
	if err != nil {
		return usageError(err.Error())
	}
	if !set {
		return usageError("client set: nothing to change")
	}
	var recs []state.Record
	rec, err := c.sign(model.KindPolicy, pid, pol, false)
	if err != nil {
		return err
	}
	recs = append(recs, rec)
	if client.PolicyID != pid {
		nc := *client
		nc.PolicyID = pid
		rec, err := c.sign(model.KindClient, cid, nc, false)
		if err != nil {
			return err
		}
		recs = append(recs, rec)
	}
	if err := c.commit(ctx, recs...); err != nil {
		return err
	}
	e.logf("limits of %q updated", client.Name)
	return nil
}

func cmdClientStatus(ctx context.Context, e *env, action string, args []string) error {
	fs := newFlags(e, "client "+action)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("client " + action + " CLIENT")
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	cid, client, err := findClient(c.view(), pos[0])
	if err != nil {
		return err
	}
	want := map[string]string{"pause": model.ClientPaused, "resume": model.ClientActive, "revoke": model.ClientRevoked}[action]
	if client.Status == model.ClientRevoked && want != model.ClientRevoked {
		return errors.New("client is revoked; revocation is permanent, create a new client")
	}
	nc := *client
	nc.Status = want
	rec, err := c.sign(model.KindClient, cid, nc, false)
	if err != nil {
		return err
	}
	if err := c.commit(ctx, rec); err != nil {
		return err
	}
	e.logf("client %q is now %s", client.Name, want)
	return nil
}

func cmdClientList(ctx context.Context, e *env, args []string) error {
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	v := c.view()
	usage := c.usage(ctx)
	period := model.Period(time.Now())
	ids := sortedKeys(v.Clients)
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tDEVICES\tUSED ("+period+")\tQUOTA\tEXPIRES")
	for _, id := range ids {
		cl := v.Clients[id]
		p, ok := v.PolicyOf(cl)
		quota, exp, maxDev := "-", "-", ""
		if !ok {
			quota = "policy missing"
		} else {
			if p.QuotaBytes > 0 {
				quota = bytesHuman(p.QuotaBytes)
			}
			if p.ExpiresAt != nil {
				exp = p.ExpiresAt.Format(time.RFC3339)
			}
			if p.MaxDevices > 0 {
				maxDev = "/" + strconv.Itoa(p.MaxDevices)
			}
		}
		used := policy.ClientUsage(v, usage, id, period)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d%s\t%s\t%s\t%s\n", id, cl.Name, cl.Status,
			len(v.ClientDevices(id)), maxDev, bytesHuman(used), quota, exp)
	}
	return tw.Flush()
}

func sortedKeys[T any](m map[string]T) []string {
	return slices.Sorted(maps.Keys(m))
}
