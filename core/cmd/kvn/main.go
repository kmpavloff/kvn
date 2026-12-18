// Command kvn is the admin CLI (package kvn/internal/cli) with the admin
// channel inside VLESS (docs/M3.md, 7.7): everyday commands reach the
// nodes through a short VLESS + Reality tunnel of the embedded xray engine
// and fall back to SSH; installing, upgrading and uninstalling stay on
// SSH. The network's routing rules ("kvn routing") are read with the
// app's syntax and preset catalogue. "make build" builds it as bin/kvn.
package main

import (
	"errors"

	"kvn/core/internal/admintunnel"
	"kvn/core/internal/netrouting"
	"kvn/internal/adminops"
	"kvn/internal/cli"
	"kvn/internal/model"
)

func main() { cli.Main(cli.Options{Tunnel: admintunnel.Open, Routing: syntax{}}) }

// syntax reads the network's lists with the app's syntax (cli.RoutingSyntax).
type syntax struct{}

func (syntax) Lists(reqs []cli.RoutingListReq, cur []model.RoutingList) ([]model.RoutingList, error) {
	out := make([]netrouting.ListReq, len(reqs))
	for i, r := range reqs {
		out[i] = netrouting.ListReq{ID: r.ID, Name: r.Name, Action: r.Action, Preset: r.Preset, URL: r.URL,
			Format: r.Format, Entries: r.Entries, Text: r.Text}
	}
	ls, err := netrouting.Lists(out, cur)
	var ne *netrouting.Error
	if errors.As(err, &ne) {
		return nil, &adminops.Error{Code: ne.Code, Err: ne.Err}
	}
	return ls, err
}

func (syntax) Display(domains, cidrs []string) []string {
	return netrouting.DisplayEntries(domains, cidrs)
}
