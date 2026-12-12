package main

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"kvn/internal/model"
	"kvn/internal/policy"
	"kvn/internal/vless"
)

func cmdDeviceAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device add")
	name := fs.String("name", "", "device name (default: <client>-<n>)")
	typ := fs.String("type", model.DeviceThird, "device type: app, router, third-party")
	qr := fs.Bool("qr", false, "also print the link as a QR code")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("device add CLIENT [--name NAME] [--type TYPE] [--qr]")
	}
	switch *typ {
	case model.DeviceApp, model.DeviceRouter, model.DeviceThird:
	default:
		return usageError("bad --type " + *typ)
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
	if client.Status == model.ClientRevoked {
		return errors.New("client is revoked")
	}
	if !policy.CanAddDevice(v, cid) {
		return errors.New("client has reached its device limit (or its policy is missing)")
	}
	if *name == "" {
		*name = fmt.Sprintf("%s-%d", client.Name, len(v.ClientDevices(cid))+1)
	}
	did := model.NewID("d")
	dev := model.Device{
		ClientID:  cid,
		Name:      *name,
		Type:      *typ,
		CreatedAt: time.Now().UTC(),
		VLESSUUID: model.NewUUID(),
	}
	rec, err := c.sign(model.KindDevice, did, dev, false)
	if err != nil {
		return err
	}
	if err := c.commit(ctx, rec); err != nil {
		return err
	}
	e.logf("device %s (%s) added to %q", did, *name, client.Name)
	return printLinks(e, c.view(), did, *qr)
}

// printLinks prints one vless:// link per active node with VLESS enabled.
func printLinks(e *env, v *model.View, deviceID string, qr bool) error {
	dev := v.Devices[deviceID]
	n := 0
	for _, nid := range sortedKeys(v.Nodes) {
		node := v.Nodes[nid]
		if node.VLESS == nil || node.Status == model.NodeExcluded {
			continue
		}
		l, err := vless.NewLink(node, dev, dev.Name+"@"+node.Name)
		if err != nil {
			return err
		}
		fmt.Fprintln(e.out, l.String())
		if qr {
			if err := printQR(e.out, l.String()); err != nil {
				return err
			}
		}
		n++
	}
	if n == 0 {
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
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	v := c.view()
	did, _, err := findDevice(v, pos[0])
	if err != nil {
		return err
	}
	return printLinks(e, v, did, *qr)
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
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	did, dev, err := findDevice(c.view(), pos[0])
	if err != nil {
		return err
	}
	rec, err := c.sign(model.KindDevice, did, nil, true)
	if err != nil {
		return err
	}
	if err := c.commit(ctx, rec); err != nil {
		return err
	}
	e.logf("device %s (%s) revoked", did, dev.Name)
	return nil
}

func cmdDeviceList(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "device list")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	c, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer c.Close()
	v := c.view()
	filter := ""
	if len(pos) > 0 {
		if filter, _, err = findClient(v, pos[0]); err != nil {
			return err
		}
	}
	decisions := policy.Evaluate(v, c.usage(ctx), time.Now())
	tw := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tCLIENT\tTYPE\tCREATED\tACCESS")
	for _, id := range sortedKeys(v.Devices) {
		d := v.Devices[id]
		if filter != "" && d.ClientID != filter {
			continue
		}
		access := "allowed"
		if dec := decisions[id]; !dec.Allowed {
			access = "blocked: " + dec.Reason
		}
		cname := d.ClientID
		if cl, ok := v.Clients[d.ClientID]; ok {
			cname = cl.Name
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", id, d.Name, cname, d.Type, d.CreatedAt.Format("2006-01-02"), access)
	}
	return tw.Flush()
}
