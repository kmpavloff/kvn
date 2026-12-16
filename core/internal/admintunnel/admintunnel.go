// Package admintunnel opens the admin's tunnels to nodes for the admin API
// inside VLESS (docs/M3.md, 7.7): the embedded engine without local
// inbounds (engine.ModeDial) with one VLESS + Reality server, the node, and
// the peer user's credential. It implements adminops.Tunnel for the app
// core and the CLI; package adminops itself does not link xray.
package admintunnel

import (
	"context"
	"net"

	"kvn/core/engine"
	"kvn/core/profile"
	"kvn/internal/adminops"
)

// Open starts a tunnel to the node of ep. The engine connects lazily, so
// ctx is not needed here: the first dial does the Reality handshake under
// its own context.
func Open(_ context.Context, ep adminops.VLESSEndpoint) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	p := &profile.Profile{Version: profile.Version, Name: "admin", Servers: []profile.Server{{
		ID: "vless:" + ep.NodeID, Name: ep.NodeID, Protocol: profile.ProtocolVLESS,
		VLESS: &profile.VLESS{Address: ep.Address, Port: ep.Port, UUID: ep.UUID, Flow: profile.FlowVision,
			SNI: ep.SNI, Fingerprint: ep.Fingerprint, PublicKey: ep.PublicKey, ShortID: ep.ShortID},
	}}}
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	pj, err := p.JSON()
	if err != nil {
		return nil, nil, err
	}
	e := engine.New(nil)
	if err := e.Start(string(pj), &engine.Options{Mode: engine.ModeDial}); err != nil {
		return nil, nil, err
	}
	return e.DialContext, func() { e.Stop() }, nil
}

var _ adminops.Tunnel = Open
