package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
)

// Split tunnelling settings (docs/M5.md, 5). Each access has its own:
//
//	<access dir>/routing.json   mode, "my sites", lists (routing.Settings)
//	<client dir>/lists/<id>     an imported list file, by the SHA-256 of its text
//
// Both go through the store of the state files (the app seals them); a
// missing routing.json is the default settings (no migration needed).
// Removing an access removes its routing.json with its directory; list
// files no access refers to are deleted (Accesses.PruneLists).

// RoutingFile is the name of an access's routing settings.
const RoutingFile = "routing.json"

// ListsDir is the directory of list files in the client directory.
const ListsDir = "lists"

// listFile is a stored list: parsed entries, not the text.
type listFile struct {
	Version    int       `json:"version"`
	Format     string    `json:"format"`
	Domains    []string  `json:"domains"`
	CIDRs      []string  `json:"cidrs"`
	Skipped    int       `json:"skipped"`
	ImportedAt time.Time `json:"imported_at"`
}

func (c *Client) listsPath() string {
	if c.listsDir != "" {
		return c.listsDir
	}
	return filepath.Join(c.dir, ListsDir)
}

// Routing returns the access's routing settings (the defaults if it has
// none). A file that cannot be read is ErrCorruptState.
func (c *Client) Routing() (*routing.Settings, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.routingLocked()
}

func (c *Client) routingLocked() (*routing.Settings, error) {
	if c.gone {
		return nil, ErrNoAccess
	}
	b, err := c.data.Read(filepath.Join(c.dir, RoutingFile))
	if errors.Is(err, os.ErrNotExist) {
		return routing.DefaultSettings(), nil
	} else if err != nil {
		return nil, fmt.Errorf("client: %s: %w", RoutingFile, corruptState(err))
	}
	var s routing.Settings
	if err := json.Unmarshal(b, &s); err != nil || s.Version != routing.SettingsVersion {
		return nil, fmt.Errorf("%w (%s cannot be read)", ErrCorruptState, RoutingFile)
	}
	s.Normalize()
	return &s, nil
}

// SetRouting stores the access's routing settings (validated by the
// caller: routing.Settings.Validate).
func (c *Client) SetRouting(s *routing.Settings) error {
	s.Normalize()
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone {
		return ErrNoAccess
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	return c.data.Write(filepath.Join(c.dir, RoutingFile), b)
}

// SaveList stores an imported list (its text parsed into p) and returns
// its ID, the SHA-256 of the text. The same text gives the same file.
func (c *Client) SaveList(text string, p *routing.Parsed) (string, error) {
	sum := sha256.Sum256([]byte(text))
	id := hex.EncodeToString(sum[:])
	b, err := json.Marshal(listFile{Version: 1, Format: p.Format, Domains: p.Domains, CIDRs: p.CIDRs, Skipped: p.Skipped, ImportedAt: c.now().UTC()})
	if err != nil {
		return "", err
	}
	dir := c.listsPath()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return id, c.data.Write(filepath.Join(dir, id), b)
}

// List returns the content of a stored list file (routing.ErrFileMissing
// if there is none or it cannot be read).
func (c *Client) List(id string) (*routing.Content, error) {
	if !routing.ValidFileID(id) {
		return nil, routing.ErrFileMissing
	}
	b, err := c.data.Read(filepath.Join(c.listsPath(), id))
	if err != nil {
		return nil, routing.ErrFileMissing
	}
	var f listFile
	if json.Unmarshal(b, &f) != nil || f.Version != 1 {
		return nil, routing.ErrFileMissing
	}
	return &routing.Content{Domains: f.Domains, CIDRs: f.CIDRs}, nil
}

// HasList reports whether a list file is stored.
func (c *Client) HasList(id string) bool {
	_, err := c.List(id)
	return err == nil
}

// CompiledRouting compiles the access's settings with the network's
// layer (network.go). A state file that cannot be read gives no network
// layer.
func (c *Client) CompiledRouting() (*routing.Compiled, error) {
	s, err := c.Routing()
	if err != nil {
		return nil, err
	}
	var net *routing.Network
	if nr, err := c.NetworkRules(); err == nil {
		net = c.network(nr)
	}
	return routing.Compile(s, net, c.Content), nil
}

// engineRouting is the compiled routing for the engine profile, with the
// network's rules nr. Settings that cannot be read give no routing
// (everything through the tunnel, the safe way); routing.get reports the
// damage.
func (c *Client) engineRoutingLocked(nr *NetworkRules) profile.Routing {
	s, err := c.routingLocked()
	if err != nil {
		return profile.Routing{}
	}
	return routing.Compile(s, c.network(nr), c.Content).Routing
}
