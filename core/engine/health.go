package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"

	"kvn/core/internal/xrayconf"
)

// CheckHealth fetches url (default DefaultHealthURL) through the tunnel —
// always through the proxy outbound, whatever the route lists say — and
// returns the time to the response headers in milliseconds.
func (e *Engine) CheckHealth(url string, timeoutMs int32) (int64, error) {
	ctx, cancel := withTimeout(timeoutMs)
	defer cancel()
	return e.checkHealth(ctx, url)
}

func (e *Engine) checkHealth(ctx context.Context, url string) (int64, error) {
	inst, err := e.instance()
	if err != nil {
		return 0, err
	}
	if url == "" {
		url = DefaultHealthURL
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (gonet.Conn, error) {
			return dialProxy(ctx, inst, network, addr)
		},
		DisableKeepAlives: true,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("health: %w", err)
	}
	elapsed := time.Since(start)
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("health: status %s", resp.Status)
	}
	return elapsed.Milliseconds(), nil
}

// DialContext opens a TCP connection to addr (host:port; a name is
// resolved by the server side) through the tunnel of the running engine,
// bypassing the profile's routing. For Go callers in the process (package
// kvn/core/client); gomobile bindings skip it (unsupported types).
func (e *Engine) DialContext(ctx context.Context, network, addr string) (gonet.Conn, error) {
	inst, err := e.instance()
	if err != nil {
		return nil, err
	}
	return dialProxy(ctx, inst, network, addr)
}

// dialProxy opens a TCP connection to addr through the proxy outbound of
// a running instance, without any inbound (used for health checks and,
// later, the in-tunnel cluster API of spec 4.5).
func dialProxy(ctx context.Context, inst *core.Instance, network, addr string) (gonet.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("dial: only tcp is supported")
	}
	dest, err := net.ParseDestination("tcp:" + addr)
	if err != nil {
		return nil, err
	}
	ctx = session.SetForcedOutboundTagToContext(ctx, xrayconf.TagProxy)
	return core.Dial(ctx, inst, dest)
}
