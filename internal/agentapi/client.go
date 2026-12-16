package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Client calls a kvn-agent. Dial lets the caller route connections, e.g.
// through an SSH tunnel; the address passed to it is always DefaultAddr
// unless Addr is set.
type Client struct {
	Addr string
	HTTP *http.Client
	// Sign, if set, signs each request (the admin API inside VLESS:
	// AdminSigner); body is the request body (empty for GET).
	Sign func(req *http.Request, body []byte)
}

// NewClient returns a client whose connections are opened by dial.
func NewClient(addr string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Client {
	if addr == "" {
		addr = DefaultAddr
	}
	tr := &http.Transport{
		DialContext:         dial,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{Addr: addr, HTTP: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
}

// APIError is a non-2xx response.
type APIError struct {
	Status int
	// Code is the error code, if the agent gave one (the admin listener
	// inside VLESS does: CodeUnauthorized, ...).
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("agent: %d: %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("agent: %d: %s", e.Status, e.Message)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var raw []byte
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		raw, body = b, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.Addr+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Sign != nil {
		c.Sign(req, raw)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct {
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = string(b)
		}
		return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) Info(ctx context.Context) (*Info, error) {
	var v Info
	return &v, c.do(ctx, http.MethodGet, "/v1/info", nil, &v)
}

func (c *Client) Health(ctx context.Context) (*Health, error) {
	var v Health
	return &v, c.do(ctx, http.MethodGet, "/v1/health", nil, &v)
}

func (c *Client) Apply(ctx context.Context, req ApplyRequest) (*ApplyResponse, error) {
	var v ApplyResponse
	return &v, c.do(ctx, http.MethodPost, "/v1/records", req, &v)
}

func (c *Client) Sync(ctx context.Context, req SyncRequest) (*SyncResponse, error) {
	var v SyncResponse
	return &v, c.do(ctx, http.MethodPost, "/v1/sync", req, &v)
}

func (c *Client) Usage(ctx context.Context) (*UsageResponse, error) {
	var v UsageResponse
	return &v, c.do(ctx, http.MethodGet, "/v1/usage", nil, &v)
}

// Reports returns the node reports the agent holds (agents before M3.2
// answer 404).
func (c *Client) Reports(ctx context.Context) (*ReportsResponse, error) {
	var v ReportsResponse
	return &v, c.do(ctx, http.MethodGet, "/v1/reports", nil, &v)
}

func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	var v StatusResponse
	return &v, c.do(ctx, http.MethodGet, "/v1/status", nil, &v)
}
