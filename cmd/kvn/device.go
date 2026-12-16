package main

import (
	"context"
	"fmt"
	"text/tabwriter"
	"time"

	"kvn/internal/adminops"
)

func cmdDeviceAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device add")
	name := fs.String("name", "", "device name (default: <client>-<n>)")
	typ := fs.String("type", "", "device type: app, router, third-party (default: app with --invite, else third-party)")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	inv := fs.Bool("invite", false, "print a one-time kvn:// invite link for the kvn app instead of vless:// links")
	ttl := fs.Duration("invite-ttl", adminops.DefaultInviteTTL, "how long the invite link stays usable")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("device add CLIENT [--name NAME] [--type TYPE] [--invite [--invite-ttl 72h]] [--qr]")
	}
	if *ttl <= 0 {
		return usageError("--invite-ttl must be positive")
	}
	res, err := e.ops.DeviceAdd(ctx, adminops.DeviceAddRequest{Client: pos[0], Name: *name, Type: *typ, Invite: *inv, InviteTTL: *ttl})
	if err != nil {
		return err
	}
	e.logf("device %s (%s) added to %q", res.DeviceID, res.Name, res.Client)
	if res.Invite != nil {
		return printInvite(e, res.Invite, *qr)
	}
	return printLinks(e, res.DeviceID, res.Links, *qr)
}

// printInvite prints a kvn:// invite link.
func printInvite(e *env, inv *adminops.InviteInfo, qr bool) error {
	fmt.Fprintln(e.out, inv.Link)
	if qr {
		if err := printQR(e.out, inv.Link); err != nil {
			return err
		}
	}
	e.logf("one-time invite for the kvn app, valid until %s; it holds no device credentials",
		inv.ExpiresAt.Local().Format("2006-01-02 15:04"))
	return nil
}

func cmdDeviceInvite(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device invite")
	ttl := fs.Duration("ttl", adminops.DefaultInviteTTL, "how long the invite link stays usable")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	reset := fs.Bool("reset", false, "also for a device whose app has enrolled (reinstall, new phone): give it a new credential;\n"+
		"the installation that enrolled stops working now, the one that accepts the new link takes over\n"+
		"(the device keeps its ID, name, client, limits and traffic)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("device invite DEVICE [--ttl 72h] [--reset] [--qr]")
	}
	if *ttl <= 0 {
		return usageError("--ttl must be positive")
	}
	inv, err := e.ops.DeviceInvite(ctx, adminops.DeviceInviteRequest{Device: pos[0], TTL: *ttl, Reset: *reset})
	if err != nil {
		return err
	}
	if inv.Reset {
		e.logf("WARNING: the device's previous credentials no longer work; the app that enrolled before shows that access moved to another installation")
	}
	return printInvite(e, inv, *qr)
}

// printLinks prints a device's vless:// links, one per server.
func printLinks(e *env, deviceID string, links []adminops.Link, qr bool) error {
	for _, l := range links {
		fmt.Fprintln(e.out, l.URL)
		if qr {
			if err := printQR(e.out, l.URL); err != nil {
				return err
			}
		}
	}
	if len(links) == 0 {
		e.logf("no servers with VLESS yet: add one with \"kvn server add\", then run \"kvn device link %s\"", deviceID)
	}
	return nil
}

func cmdDeviceLink(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device link")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("device link DEVICE [--qr]")
	}
	did, links, err := e.ops.DeviceLinks(ctx, pos[0])
	if err != nil {
		return err
	}
	return printLinks(e, did, links, *qr)
}

func cmdDeviceRevoke(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device revoke")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("device revoke DEVICE")
	}
	did, name, err := e.ops.DeviceRevoke(ctx, pos[0])
	if err != nil {
		return err
	}
	e.logf("device %s (%s) revoked", did, name)
	return nil
}

func cmdDeviceList(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device list")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	filter := ""
	if len(pos) > 0 {
		filter = pos[0]
	}
	list, err := e.ops.DeviceList(ctx, filter)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tCLIENT\tTYPE\tCREATED\tAPP\tACCESS")
	for _, d := range list {
		access := "allowed"
		if !d.Allowed {
			access = "blocked: " + d.BlockReason
		}
		cname := d.ClientName
		if cname == "" {
			cname = d.ClientID
		}
		app := "-"
		switch {
		case d.EnrolledAt != nil:
			app = "enrolled " + d.EnrolledAt.Local().Format("2006-01-02")
		case d.InviteExpiresAt != nil && time.Now().Before(*d.InviteExpiresAt):
			app = "invited until " + d.InviteExpiresAt.Local().Format("2006-01-02 15:04")
		case d.InviteExpiresAt != nil:
			app = "invite expired"
		}
		if d.EnrollConflict {
			// Two installations took the link (a leaked link): one lost
			// access; "device invite --reset" settles it.
			app += " (link used twice)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, cname, d.Type, d.CreatedAt.Format("2006-01-02"), app, access)
	}
	return tw.Flush()
}
