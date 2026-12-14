package main

import (
	"context"
	"encoding/json"
	"fmt"
	"text/tabwriter"
	"time"

	"kvn/internal/adminops"
	"kvn/internal/model"
)

// usageRow is one line of "kvn usage" (its --json form).
type usageRow = adminops.UsageRow

func cmdUsage(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "usage")
	period := fs.String("period", model.Period(time.Now()), "period YYYY-MM")
	asJSON := fs.Bool("json", false, "JSON output")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	rows, err := e.ops.Usage(ctx, *period)
	if err != nil {
		return err
	}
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
