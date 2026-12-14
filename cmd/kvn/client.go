package main

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"kvn/internal/adminops"
	"kvn/internal/model"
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

// limits converts the flags that were set.
func (l limitFlags) limits(fs *flag.FlagSet) (adminops.Limits, error) {
	var out adminops.Limits
	var err error
	fs.Visit(func(f *flag.Flag) {
		if err != nil {
			return
		}
		switch f.Name {
		case "quota":
			var q uint64
			q, err = parseSize(*l.quota)
			out.QuotaBytes = &q
		case "expires":
			out.ExpiresAt, err = adminops.ParseExpiry(*l.expires)
			out.ClearExpiry = out.ExpiresAt == nil
		case "max-devices":
			n := *l.maxDevices
			if n < 0 {
				err = usageError("--max-devices must be >= 0")
			}
			out.MaxDevices = &n
		}
	})
	if err != nil {
		return out, usageError(err.Error())
	}
	return out, nil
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
	limits, err := lf.limits(fs)
	if err != nil {
		return err
	}
	res, err := e.ops.ClientAdd(ctx, pos[0], limits)
	if err != nil {
		return err
	}
	e.logf("client %q created", res.Name)
	fmt.Fprintln(e.out, res.ID)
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
	limits, err := lf.limits(fs)
	if err != nil {
		return err
	}
	res, err := e.ops.ClientSet(ctx, pos[0], limits)
	if err != nil {
		return err
	}
	e.logf("limits of %q updated", res.Name)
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
	res, err := e.ops.ClientSetStatus(ctx, pos[0], action)
	if err != nil {
		return err
	}
	e.logf("client %q is now %s", res.Name, res.Status)
	return nil
}

func cmdClientList(ctx context.Context, e *env, args []string) error {
	list, err := e.ops.ClientList(ctx)
	if err != nil {
		return err
	}
	period := adminopsPeriod(list)
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tDEVICES\tUSED ("+period+")\tQUOTA\tEXPIRES")
	for _, cl := range list {
		quota, exp, maxDev := "-", "-", ""
		if cl.PolicyMissing {
			quota = "policy missing"
		} else {
			if cl.QuotaBytes > 0 {
				quota = bytesHuman(cl.QuotaBytes)
			}
			if cl.ExpiresAt != nil {
				exp = cl.ExpiresAt.Format(time.RFC3339)
			}
			if cl.MaxDevices > 0 {
				maxDev = "/" + strconv.Itoa(cl.MaxDevices)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d%s\t%s\t%s\t%s\n", cl.ID, cl.Name, cl.Status,
			cl.Devices, maxDev, bytesHuman(cl.UsedBytes), quota, exp)
	}
	return tw.Flush()
}

// adminopsPeriod is the usage period of a client list (this month when
// the list is empty).
func adminopsPeriod(list []adminops.ClientInfo) string {
	if len(list) > 0 {
		return list[0].Period
	}
	return model.Period(time.Now())
}
