package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"text/tabwriter"
	"time"

	"kvn/internal/model"
	"kvn/internal/state"
)

// usage merges the traffic counters of every connected server. Counters
// are grow-only, so merging replicated copies takes the maximum.
func (c *cluster) usage(ctx context.Context) *state.UsageSet {
	set := state.NewUsageSet()
	for _, s := range c.sessions {
		resp, err := s.api.Usage(ctx)
		if err != nil {
			c.e.logf("warning: %s: usage: %v", s.srv.Name, err)
			continue
		}
		for _, u := range resp.Entries {
			set.Merge(u.UsageKey, u.Usage)
		}
	}
	return set
}

// usageRow is one line of "kvn usage".
type usageRow struct {
	Period     string `json:"period"`
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Node       string `json:"node"`
	Up         uint64 `json:"up"`
	Down       uint64 `json:"down"`
}

func cmdUsage(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "usage")
	period := fs.String("period", model.Period(time.Now()), "period YYYY-MM")
	asJSON := fs.Bool("json", false, "JSON output")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	if len(c.sessions) == 0 && len(c.servers) > 0 {
		return fmt.Errorf("no server reachable")
	}
	v := c.view()
	nodeName := map[string]string{}
	for id, n := range v.Nodes {
		nodeName[id] = n.Name
	}
	rows := []usageRow{}
	for k, u := range c.usage(ctx).Snapshot() {
		if k.Period != *period {
			continue
		}
		r := usageRow{Period: k.Period, DeviceID: k.Device, Node: k.Node, Up: u.Up, Down: u.Down}
		if n, ok := nodeName[k.Node]; ok {
			r.Node = n
		}
		if d, ok := v.Devices[k.Device]; ok {
			r.DeviceName, r.ClientID = d.Name, d.ClientID
			if cl, ok := v.Clients[d.ClientID]; ok {
				r.ClientName = cl.Name
			}
		} else {
			r.DeviceName = "(deleted)"
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ClientName != rows[j].ClientName {
			return rows[i].ClientName < rows[j].ClientName
		}
		if rows[i].DeviceID != rows[j].DeviceID {
			return rows[i].DeviceID < rows[j].DeviceID
		}
		return rows[i].Node < rows[j].Node
	})
	if *asJSON {
		enc := json.NewEncoder(e.out)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CLIENT\tDEVICE\tNODE\tUP\tDOWN\tTOTAL")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s (%s)\t%s\t%s\t%s\t%s\n", r.ClientName, r.DeviceName, r.DeviceID, r.Node,
			bytesHuman(r.Up), bytesHuman(r.Down), bytesHuman(r.Up+r.Down))
	}
	return tw.Flush()
}
