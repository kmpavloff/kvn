// Package nodeprobe checks whether a node answers through a tunnel with
// given credentials (docs/M3.md, 6.2): an HTTP request with an empty body
// to the client API inside the tunnel. Any HTTP answer of the agent (it
// refuses the empty body with 400) means the node is reachable and the
// tunnel works; no device key is needed, so the check also runs in the
// Apple Network Extension. It learns nothing about access: a paused
// device's credentials do not get through the node at all, so such a
// probe fails like a dead node.
package nodeprobe

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"kvn/core/engine"
	"kvn/internal/clientapi"
)

// Dial dials through a tunnel.
type Dial = func(ctx context.Context, network, addr string) (net.Conn, error)

// Probe opens a short tunnel (engine.ModeDial) to the first server of the
// profile, asks the node through it and closes it. It returns the time
// from the request to the answer's headers (the tunnel's handshake and a
// round trip: the latency the app shows). ctx bounds everything.
func Probe(ctx context.Context, profileJSON string) (time.Duration, error) {
	e := engine.New(nil)
	if err := e.Start(profileJSON, &engine.Options{Mode: engine.ModeDial}); err != nil {
		return 0, err
	}
	defer e.Stop()
	return Through(ctx, e.DialContext)
}

// Through asks the node through an open tunnel (the running engine, or a
// temporary one).
func Through(ctx context.Context, dial Dial) (time.Duration, error) {
	hc := &http.Client{Transport: &http.Transport{
		// Always the service name through the tunnel, never a local
		// resolution.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, clientapi.ServiceAddr)
		},
		DisableKeepAlives: true,
		Proxy:             nil,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+clientapi.ServiceHost+clientapi.PathStatus, strings.NewReader(""))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	return took, nil
}
