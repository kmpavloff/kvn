package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Traffic is a pair of cumulative byte counters since the xray process
// started (or since the counter was created).
type Traffic struct {
	Up   uint64
	Down uint64
}

// API is the subset of the xray API the agent uses.
type API interface {
	// Users lists the users currently loaded into the inbound.
	Users(ctx context.Context) ([]User, error)
	AddUsers(ctx context.Context, port int, users []User) error
	RemoveUsers(ctx context.Context, emails []string) error
	// UserStats returns cumulative per-user counters keyed by email.
	UserStats(ctx context.Context) (map[string]Traffic, error)
	// Uptime returns seconds since the xray process started.
	Uptime(ctx context.Context) (int64, error)
}

// CLI implements API by running "xray api ..." subcommands.
type CLI struct {
	Bin    string // path to the xray binary
	Server string // API address, e.g. 127.0.0.1:10085
	// TmpDir holds short-lived files with user credentials; it must not be
	// readable by other users.
	TmpDir  string
	Timeout time.Duration
}

func (c *CLI) run(ctx context.Context, args ...string) ([]byte, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
	defer cancel()
	full := append([]string{"api", args[0], "-s", c.Server, "-t", strconv.Itoa(int(timeout / time.Second))}, args[1:]...)
	cmd := exec.CommandContext(ctx, c.Bin, full...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("xray api %s: %w: %s", args[0], err, firstLine(errb.String()+out.String()))
	}
	return out.Bytes(), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (c *CLI) Users(ctx context.Context) ([]User, error) {
	out, err := c.run(ctx, "inbounduser", "-tag="+InboundTag)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Users []struct {
			Email   string `json:"email"`
			Account struct {
				ID string `json:"id"`
			} `json:"account"`
		} `json:"users"`
	}
	if err := json.Unmarshal(jsonPart(out), &resp); err != nil {
		return nil, fmt.Errorf("xray api inbounduser: %w", err)
	}
	users := make([]User, 0, len(resp.Users))
	for _, u := range resp.Users {
		users = append(users, User{Email: u.Email, UUID: u.Account.ID})
	}
	return users, nil
}

var addedRe = regexp.MustCompile(`Added (\d+) user`)
var removedRe = regexp.MustCompile(`Removed (\d+) user`)

func (c *CLI) AddUsers(ctx context.Context, port int, users []User) error {
	if len(users) == 0 {
		return nil
	}
	clients := make([]any, 0, len(users))
	for _, u := range users {
		clients = append(clients, map[string]any{"id": u.UUID, "email": u.Email, "flow": "xtls-rprx-vision", "level": 0})
	}
	body, err := json.Marshal(map[string]any{"inbounds": []any{map[string]any{
		"tag": InboundTag, "protocol": "vless", "port": port,
		"settings": map[string]any{"clients": clients, "decryption": "none"},
	}}})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(c.TmpDir, "adu-*.json")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	out, err := c.run(ctx, "adu", filepath.Clean(name))
	if err != nil {
		return err
	}
	// "xray api adu" exits 0 even when the server rejects a user.
	if m := addedRe.FindSubmatch(out); m == nil || string(m[1]) != strconv.Itoa(len(users)) {
		return fmt.Errorf("xray api adu: added fewer users than requested: %s", lastLine(string(out)))
	}
	return nil
}

func (c *CLI) RemoveUsers(ctx context.Context, emails []string) error {
	if len(emails) == 0 {
		return nil
	}
	out, err := c.run(ctx, append([]string{"rmu", "-tag=" + InboundTag}, emails...)...)
	if err != nil {
		return err
	}
	if m := removedRe.FindSubmatch(out); m == nil || string(m[1]) != strconv.Itoa(len(emails)) {
		return fmt.Errorf("xray api rmu: removed fewer users than requested: %s", lastLine(string(out)))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (c *CLI) UserStats(ctx context.Context) (map[string]Traffic, error) {
	out, err := c.run(ctx, "statsquery", "-pattern", "user>>>")
	if err != nil {
		return nil, err
	}
	return parseStats(out)
}

func parseStats(out []byte) (map[string]Traffic, error) {
	var resp struct {
		Stat []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(jsonPart(out), &resp); err != nil {
		return nil, fmt.Errorf("xray api statsquery: %w", err)
	}
	m := map[string]Traffic{}
	for _, s := range resp.Stat {
		// user>>>EMAIL>>>traffic>>>uplink
		parts := strings.Split(s.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		// protojson may encode int64 as a string; accept both.
		v, err := strconv.ParseUint(strings.Trim(string(s.Value), `"`), 10, 64)
		if err != nil && len(s.Value) > 0 {
			return nil, fmt.Errorf("xray api statsquery: bad value for %s", s.Name)
		}
		t := m[parts[1]]
		switch parts[3] {
		case "uplink":
			t.Up = v
		case "downlink":
			t.Down = v
		}
		m[parts[1]] = t
	}
	return m, nil
}

func (c *CLI) Uptime(ctx context.Context) (int64, error) {
	out, err := c.run(ctx, "statssys")
	if err != nil {
		return 0, err
	}
	var resp struct {
		Uptime json.RawMessage `json:"Uptime"`
	}
	if err := json.Unmarshal(jsonPart(out), &resp); err != nil {
		return 0, fmt.Errorf("xray api statssys: %w", err)
	}
	if len(resp.Uptime) == 0 {
		return 0, nil // a freshly started xray omits zero fields
	}
	return strconv.ParseInt(strings.Trim(string(resp.Uptime), `"`), 10, 64)
}

// jsonPart strips anything before the first '{' (the CLI sometimes prints
// status lines before the JSON).
func jsonPart(b []byte) []byte {
	if i := bytes.IndexByte(b, '{'); i >= 0 {
		return b[i:]
	}
	return []byte("{}")
}

// Version runs "xray version" and returns e.g. "26.11.9".
func Version(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return "", err
	}
	f := strings.Fields(firstLine(string(out)))
	if len(f) >= 2 {
		return f[1], nil
	}
	return "", fmt.Errorf("xray version: unexpected output")
}
