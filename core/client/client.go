// Package client is the app side of invites and profiles (docs/M2.md,
// section 3): accept a kvn:// invite, keep the device key and the verified
// profile, refresh it through the tunnel, and fall back to the enrollment
// user to learn why access stopped.
//
// Trust: the root key comes from the invite link (and later only from a
// root change announced by a node the app already knows, see Refresh).
// Every record from a node is verified against it with the cluster's trust
// rules (kvn/internal/state); a node cannot add nodes, credentials or
// policies no admin signed. What a node says about usage and status is its
// own observation.
//
// The exported surface follows package engine: plain types and JSON
// strings, so it can be bound with gomobile. Storage is a directory owned
// by the caller; files are 0600. The device key goes through KeyStore, the
// seam for the platform key store (Keychain/Keystore, M2.4), and the state
// file (records with the device's VLESS credentials) through a
// secret.Store: the app seals both with its storage key (NewWithStores);
// FileKeyStore and plain files remain for tests and tools.
//
// A Client is one access (one network). The app keeps several, one
// active, in an Accesses list (accesses.go, issue #17).
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/nodeprobe"
	"kvn/core/profile"
	"kvn/internal/clientapi"
	"kvn/internal/invite"
	"kvn/internal/model"
	"kvn/internal/secret"
	"kvn/internal/state"
)

// KeyStore keeps the device private key (an Ed25519 seed, 32 bytes). The
// platform implementation (M2.4) encrypts it with a key from Keychain or
// Keystore.
type KeyStore interface {
	// LoadDeviceKey returns the stored seed, or an empty slice if there
	// is none yet.
	LoadDeviceKey() ([]byte, error)
	SaveDeviceKey(seed []byte) error
}

// FileKeyStore keeps the seed in Dir/device.key, mode 0600, unencrypted.
type FileKeyStore struct{ Dir string }

func (f *FileKeyStore) LoadDeviceKey() ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(f.Dir, "device.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (f *FileKeyStore) SaveDeviceKey(seed []byte) error {
	return writeFile(f.Dir, "device.key", seed)
}

// dialFunc dials through a tunnel.
type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// Tunnel opens a tunnel with an engine profile (JSON) for client API
// calls; tests replace it.
type tunnelFunc func(profileJSON string) (dial dialFunc, stop func(), err error)

// SetTunnel replaces how the client opens its short-lived client API
// tunnels (default: the embedded engine without local inbounds). For
// tests of packages built on this one.
func (c *Client) SetTunnel(open func(profileJSON string) (dial func(ctx context.Context, network, addr string) (net.Conn, error), stop func(), err error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tunnel = open
}

// engineTunnel starts the embedded engine without local inbounds.
func engineTunnel(profileJSON string) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	e := engine.New(nil)
	if err := e.Start(profileJSON, &engine.Options{Mode: engine.ModeDial}); err != nil {
		return nil, nil, err
	}
	return e.DialContext, func() { e.Stop() }, nil
}

// Client holds one device's enrollment.
type Client struct {
	dir    string
	keys   KeyStore
	data   secret.Store
	tunnel tunnelFunc
	now    func() time.Time
	// listsDir holds list files (routing.go); empty: dir/lists.
	listsDir string

	mu        sync.Mutex // the state on disk
	refreshMu sync.Mutex // one refresh at a time (taken before mu)
	// gone: the access was removed (Accesses.Remove); nothing is read or
	// written any more. Guarded by mu.
	gone bool
}

// New opens (creating if needed) the client directory dir, with the device
// key in a FileKeyStore there.
func New(dir string) (*Client, error) { return NewWithKeyStore(dir, &FileKeyStore{Dir: dir}) }

// NewWithKeyStore opens the client directory with a platform key store;
// the state file is plain.
func NewWithKeyStore(dir string, keys KeyStore) (*Client, error) {
	return NewWithStores(dir, keys, secret.Plain{})
}

// NewWithStores opens the client directory with a platform key store and
// a store for the state file (the app: sealed with its storage key).
func NewWithStores(dir string, keys KeyStore, data secret.Store) (*Client, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Client{dir: dir, keys: keys, data: data, tunnel: engineTunnel, now: time.Now}, nil
}

// StateFile is the name of the state file in the client directory (the
// app migrates it from a plain file once).
const StateFile = stateFile

// callTimeout bounds one client API call, including the tunnel handshake.
// A node that has just restarted xray needs a few seconds for the first
// connection; this leaves room for that without retrying.
const callTimeout = 30 * time.Second

const stateFile = "state.json"

// stored is what the client keeps on disk.
type stored struct {
	RootKey  []byte         `json:"root_key"`
	DeviceID string         `json:"device_id"`
	Records  []state.Record `json:"records"`
	// RetiredRoots are roots this device left through a root change; a
	// node can never move it back to one of them.
	RetiredRoots [][]byte `json:"retired_roots,omitempty"`
	// NodeID is the node whose observations (usage, status) are stored:
	// the one that served the last profile.
	NodeID string `json:"node_id"`
	// LastNode is the last working node: requests through a temporary
	// tunnel try it first, and the engine starts with it. Absent in state
	// files of older versions (NodeID stands in, see lastWorking).
	LastNode    string           `json:"last_node,omitempty"`
	Usage       clientapi.Usage  `json:"usage"`
	Status      clientapi.Status `json:"status"`
	UpdatedAt   time.Time        `json:"updated_at"`
	RootChanged *time.Time       `json:"root_changed_at,omitempty"`
	// PendingRoots are root changes announced by one node while the
	// cluster has two or more active nodes under the current root: the
	// device follows only when a second node announces the same root
	// (docs/M3.md, 5.7 and 12.3). One entry per node, at most
	// maxPendingRoots.
	PendingRoots []pendingRoot `json:"pending_roots,omitempty"`
	// Pinned is the server the user pinned (profile server ID,
	// "vless:<node ID>"); empty: automatic choice (docs/M3.md, 6.4).
	// Only SetPinned changes it.
	Pinned string `json:"pinned_server,omitempty"`
}

// pendingRoot is one node's announcement of a new root, verified like a
// root change that is followed, but waiting for a second node.
type pendingRoot struct {
	RootKey []byte    `json:"root_key"`
	NodeID  string    `json:"node_id"`
	At      time.Time `json:"at"`
}

// maxPendingRoots bounds the remembered announcements (one per node; a
// cluster has a handful).
const maxPendingRoots = 8

// errRootChangePending: a node announced a new root that a second node
// has yet to confirm; the device stays on its root, which is no error.
var errRootChangePending = errors.New("client: root change announced by one node; waiting for a second")

// State is what the app shows (JSON from AcceptInvite, Refresh, State).
// It holds no credentials.
type State struct {
	ClusterID   string           `json:"cluster_id"`
	ClusterName string           `json:"cluster_name,omitempty"`
	DeviceID    string           `json:"device_id"`
	DeviceName  string           `json:"device_name,omitempty"`
	ClientName  string           `json:"client_name,omitempty"`
	Status      clientapi.Status `json:"status"`
	Usage       clientapi.Usage  `json:"usage"`
	QuotaBytes  uint64           `json:"quota_bytes,omitempty"`
	ExpiresAt   *time.Time       `json:"expires_at,omitempty"`
	Nodes       []NodeInfo       `json:"nodes"`
	UpdatedAt   time.Time        `json:"updated_at"`
	// RootChangedAt is when the device last followed a root change.
	RootChangedAt *time.Time `json:"root_changed_at,omitempty"`
	// LastError explains why the last refresh fell back to the
	// enrollment user (the device's own credentials did not work).
	LastError string `json:"last_error,omitempty"`
}

type NodeInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
}

// ErrNotEnrolled: no invite accepted yet.
var ErrNotEnrolled = errors.New("client: not enrolled; accept an invite first")

// ErrAlreadyEnrolled: this app already accepted an invite.
var ErrAlreadyEnrolled = errors.New("client: this app is already enrolled")

// ErrCorruptState: the stored state or device key exists but cannot be
// read (damaged or changed: it does not decrypt, is not sealed where it
// must be, or does not parse). It is never taken for "not enrolled"; the
// way out is a new invite (AcceptInvite replaces the damaged state; the
// admin re-issues the device's invite with reset).
var ErrCorruptState = errors.New("client: the stored profile is damaged or was changed and cannot be read; accept a new invite (the admin re-issues it with reset)")

// corruptState marks read errors that mean a damaged file.
func corruptState(err error) error {
	if errors.Is(err, secret.ErrDecrypt) || errors.Is(err, secret.ErrNotSealed) {
		return fmt.Errorf("%w (%w)", ErrCorruptState, err)
	}
	return err
}

// ErrInviteExpired: the invite's expiry time has passed (checked before
// contacting the node; the node answers clientapi.CodeInviteExpired).
var ErrInviteExpired = errors.New("client: the invite has expired; ask for a new one")

func (c *Client) load() (*stored, error) {
	if c.gone {
		return nil, ErrNoAccess
	}
	b, err := c.data.Read(filepath.Join(c.dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	} else if err != nil {
		return nil, corruptState(err)
	}
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		// The parser's message may quote the file; it is not kept.
		return nil, fmt.Errorf("%w (not valid JSON)", ErrCorruptState)
	}
	return &s, nil
}

func (c *Client) save(s *stored) error {
	if c.gone {
		return ErrNoAccess
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	return c.data.Write(filepath.Join(c.dir, stateFile), b)
}

// deviceKey loads the device key, creating and storing it on first use.
// An existing key is reused, so retrying an enrollment proves the same key.
func (c *Client) deviceKey() (ed25519.PrivateKey, error) {
	seed, err := c.keys.LoadDeviceKey()
	if err != nil {
		return nil, fmt.Errorf("client: load device key: %w", corruptState(err))
	}
	return c.useDeviceKey(seed)
}

// useDeviceKey checks a loaded seed, creating and storing a new key when
// there is none.
func (c *Client) useDeviceKey(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) == 0 {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := c.keys.SaveDeviceKey(seed); err != nil {
			return nil, fmt.Errorf("client: save device key: %w", err)
		}
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w (device key)", ErrCorruptState)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// AcceptInvite enrolls this app as the invite's device through the
// enrollment user and stores the verified profile. It returns State JSON.
//
// An app whose stored status is revoked (the device or client was revoked,
// or access moved to another installation) may accept a new invite: that
// access is gone, the new profile replaces it. The device key stays, so a
// retry after a lost answer still proves the same key.
//
// A damaged state (ErrCorruptState) is replaced the same way: what it
// held cannot be used any more. A damaged device key is replaced by a new
// one then (the old enrollment needed it; a new one does not).
//
// Access that still works is refused (ErrAlreadyEnrolled); ReplaceWithInvite
// replaces it.
func (c *Client) AcceptInvite(link string) (string, error) { return c.accept(link, false) }

// ReplaceWithInvite is AcceptInvite that also replaces access that still
// works (the user confirmed it): the new invite is enrolled first, and only
// then its profile replaces the stored one in a single write of the state
// file, so a failed enrollment leaves the old access as it was. The device
// key stays, as for revoked access: it is this installation's key, and a
// retry after a lost answer proves the same key. The device record on the
// old network is not touched (it is that network's admin's); the app only
// forgets it, with the old network's servers, pinned server and root.
func (c *Client) ReplaceWithInvite(link string) (string, error) { return c.accept(link, true) }

func (c *Client) accept(link string, replace bool) (string, error) {
	// A refresh that started on the old state must not save it over the
	// new one: refreshes wait (refreshMu is taken before mu).
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, err := c.load(); err == nil {
		if s.Status.State != clientapi.StateRevoked && !replace {
			return "", ErrAlreadyEnrolled
		}
	} else if !errors.Is(err, ErrNotEnrolled) && !errors.Is(err, ErrCorruptState) {
		return "", err
	}
	inv, err := profile.ParseInviteLink(link)
	if err != nil {
		return "", err
	}
	if !c.now().Before(inv.ExpiresAt) {
		return "", ErrInviteExpired
	}
	key, err := c.deviceKey()
	if errors.Is(err, ErrCorruptState) {
		key, err = c.useDeviceKey(nil)
	}
	if err != nil {
		return "", err
	}
	ep, err := profile.FromInvite(inv)
	if err != nil {
		return "", err
	}
	p, err := c.enroll(inv, ep, key)
	if err != nil {
		return "", err
	}
	if p.RootChange != nil || p.ClusterID != inv.ClusterID() {
		return "", errors.New("client: the server moved to another cluster key since the invite was made; ask for a new invite")
	}
	s := &stored{RootKey: inv.RootKey, DeviceID: inv.DeviceID}
	if err := s.merge(p, c.now()); err != nil {
		return "", err
	}
	if err := c.save(s); err != nil {
		return "", err
	}
	return s.stateJSON("")
}

// enroll sends the enrollment to the invite's nodes in order, each
// through its own temporary tunnel, until one answers. Only a node that
// cannot be reached is skipped: any answer of a node (invite_used,
// invite_expired, ...) is final, so a real refusal is not taken to the
// next node, where a node that has not heard of the first enrollment
// could let a second key in.
func (c *Client) enroll(inv *invite.Invite, ep *profile.Profile, key ed25519.PrivateKey) (*clientapi.Profile, error) {
	var first error
	for _, i := range c.answering(ep) {
		req := clientapi.NewRequest(clientapi.MethodEnroll, inv.ClusterID(), "", inv.DeviceID, c.now())
		req.DeviceKey = key.Public().(ed25519.PublicKey)
		req.Token = inv.Token
		req.Sign(key)
		var p clientapi.Profile
		err := c.call(context.Background(), single(ep, i), clientapi.PathEnroll, req, &p, callTimeout)
		if err == nil {
			return &p, nil
		}
		var apiErr *clientapi.Error
		if errors.As(err, &apiErr) {
			return nil, fmt.Errorf("client: enroll: %w", err)
		}
		if first == nil {
			first = err
		}
	}
	if len(ep.Servers) > 1 {
		return nil, fmt.Errorf("client: enroll: none of the invite's %d servers answered: %w", len(ep.Servers), first)
	}
	return nil, fmt.Errorf("client: enroll: %w", first)
}

// enrollProbeTimeout bounds the check of an invite's nodes before
// enrolling (a variable for tests).
var enrollProbeTimeout = 5 * time.Second

// answering orders the servers of an invite's profile for enrolling: with
// several, all are checked at once (nodeprobe, through the enrollment
// user's tunnel: any answer of the agent), and those that answered come
// first, then the others, each group in the link's order. So a node that
// drops packets costs the check's few seconds instead of a whole call's
// timeout, and the enrollment goes to the first node of the link that
// answers.
func (c *Client) answering(ep *profile.Profile) []int {
	n := len(ep.Servers)
	order := make([]int, 0, n)
	if n < 2 {
		return append(order, 0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), enrollProbeTimeout)
	defer cancel()
	ok := make([]bool, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok[i] = c.probe(ctx, single(ep, i)) == nil
		}()
	}
	wg.Wait()
	for _, want := range []bool{true, false} {
		for i := range n {
			if ok[i] == want {
				order = append(order, i)
			}
		}
	}
	return order
}

// probe asks a node for any answer through a temporary tunnel.
func (c *Client) probe(ctx context.Context, ep *profile.Profile) error {
	pj, err := ep.JSON()
	if err != nil {
		return err
	}
	_, err = c.Probe(ctx, string(pj))
	return err
}

// Probe checks the first server of an engine profile (JSON) through a
// temporary tunnel, as a candidate before switching to it (nodeprobe):
// any answer of its agent; it returns the time to the answer.
func (c *Client) Probe(ctx context.Context, profileJSON string) (time.Duration, error) {
	// c.mu may be held (AcceptInvite); c.tunnel is set before use, as in
	// call.
	dial, stop, err := c.tunnel(profileJSON)
	if err != nil {
		return 0, err
	}
	defer stop()
	return nodeprobe.Through(ctx, dial)
}

// Refresh fetches the profile with the device's own credentials, through
// a temporary tunnel to one node at a time: the last working node first,
// then the others. A node that does not know the device's enrollment
// (unauthorized) or is not the node asked for (wrong_node) sends it on to
// the next. If the device's tunnels fail, it asks the nodes for the
// device's status through the enrollment user, so a paused or revoked
// device learns why instead of seeing a connection error.
func (c *Client) Refresh() (string, error) {
	return c.refresh(context.Background(), nil, true, callTimeout, "")
}

// RefreshFrom is Refresh asking node first (the node a VPN running
// elsewhere, the Apple extension, goes through), then the others.
func (c *Client) RefreshFrom(node string) (string, error) {
	return c.refresh(context.Background(), nil, true, callTimeout, node)
}

// Pinned is the server the user pinned ("" for automatic choice).
func (c *Client) Pinned() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return "", err
	}
	return s.Pinned, nil
}

// SetPinned stores the user's choice: a profile server ID, or "" for
// automatic.
func (c *Client) SetPinned(server string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return err
	}
	if s.Pinned == server {
		return nil
	}
	s.Pinned = server
	return c.save(s)
}

// RefreshThrough is Refresh through an engine that is already running
// with this device's profile (the working tunnel): the request goes to
// the engine's node; if that node cannot serve the device (it does not
// know the enrollment) or the tunnel fails, the other nodes are asked
// through temporary tunnels, as in Refresh.
func (c *Client) RefreshThrough(e *engine.Engine) (string, error) {
	if e == nil {
		return c.Refresh()
	}
	via := runningTunnel(e)
	if via == nil {
		return c.Refresh()
	}
	return c.refresh(context.Background(), via, true, callTimeout, "")
}

// CheckThrough is RefreshThrough for a quick health check of the running
// tunnel: the profile is asked only of the engine's node, through the
// tunnel (an answer of any kind means the link works); then, if the
// tunnel failed, the status through the enrollment user. Each call is
// bounded by timeout, and all end with ctx.
func (c *Client) CheckThrough(ctx context.Context, e *engine.Engine, timeout time.Duration) (string, error) {
	if e == nil {
		return "", errors.New("client: no running tunnel")
	}
	via := runningTunnel(e)
	if via == nil {
		return "", errors.New("client: the running tunnel does not go to a node of the cluster")
	}
	return c.refresh(ctx, via, false, timeout, "")
}

// tunnelTo is a running tunnel to a node.
type tunnelTo struct {
	node string
	dial dialFunc
}

// runningTunnel is the engine's tunnel, to the node of the profile server
// it connects to (engineProfile names servers "vless:<node ID>"); nil if
// the engine does not run such a server.
func runningTunnel(e *engine.Engine) *tunnelTo {
	id, ok := strings.CutPrefix(e.Server(), "vless:")
	if !ok || id == "" {
		return nil
	}
	return &tunnelTo{node: id, dial: e.DialContext}
}

// isNextNode reports whether a node's refusal sends the request on to the
// next node: the node does not know the enrollment (it was accepted by
// another node and not replicated yet) or is not the node addressed
// (another cluster's node at that address).
func isNextNode(err error) bool {
	var apiErr *clientapi.Error
	return errors.As(err, &apiErr) && (apiErr.Code == clientapi.CodeUnauthorized || apiErr.Code == clientapi.CodeWrongNode)
}

// refresh asks for the profile through via (if set) and, with spread or
// without via, through a temporary tunnel to each other node, the last
// working one first. Every request names the node it actually goes to.
//
// The first profile that verifies ends it. When none does:
//   - device_reset or another refusal than unauthorized/wrong_node from a
//     node is its final answer;
//   - if every tunnel reached its node (they all refused), the profile
//     that did not verify is reported, else the refusal (nodeRefused: the
//     tunnel works);
//   - if a tunnel failed, the status is asked through the enrollment user
//     (statusFallback); if that yields no lost access, again the profile
//     that did not verify or the refusal is reported, if there was one.
//
// first, if set, is asked first instead of the last working node.
func (c *Client) refresh(ctx context.Context, via *tunnelTo, spread bool, timeout time.Duration, first string) (string, error) {
	// Refreshes run one at a time; the state lock is held only around
	// disk access, so State and EngineProfile do not wait for the network.
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	s, err := c.load()
	var key ed25519.PrivateKey
	if err == nil {
		key, err = c.deviceKey()
	}
	c.mu.Unlock()
	if err != nil {
		return "", err
	}
	rep, err := s.replica()
	if err != nil {
		return "", err
	}
	view, _ := model.NewView(rep)
	if first == "" {
		first = s.lastWorking()
	}
	ep, nodeIDs, err := engineProfile(view, s.DeviceID, false, first)
	if err != nil {
		return c.statusFallback(ctx, s, key, view, err, timeout)
	}
	type attempt struct {
		node string
		dial dialFunc         // through the running tunnel
		ep   *profile.Profile // else a temporary tunnel with this profile
	}
	var tries []attempt
	if via != nil {
		tries = append(tries, attempt{node: via.node, dial: via.dial})
	}
	if via == nil || spread {
		for i, id := range nodeIDs {
			if via == nil || id != via.node {
				tries = append(tries, attempt{node: id, ep: single(ep, i)})
			}
		}
	}
	// The first of each: a refusal that sends on to the next node, a
	// tunnel that failed, a profile that did not verify.
	var refused, failed, rejected error
	// pending: a node announced a root change that waits for a second
	// node (noted in s); the device keeps working under its root.
	pending := false
	// current: a profile under the current root that a node served while
	// a root change is pending; the remaining nodes are still asked, so
	// that a second node can confirm the change even when nodes still on
	// the current root come first in the order (docs/M3.md, 7.8).
	var current *stored
	for _, a := range tries {
		req := clientapi.NewRequest(clientapi.MethodProfile, rep.ClusterID(), a.node, s.DeviceID, c.now())
		req.Sign(key)
		var p clientapi.Profile
		if a.dial != nil {
			err = c.callDial(ctx, a.dial, clientapi.PathProfile, req, &p, timeout)
		} else {
			err = c.call(ctx, a.ep, clientapi.PathProfile, req, &p, timeout)
		}
		var apiErr *clientapi.Error
		switch {
		case err == nil:
		case errors.As(err, &apiErr) && apiErr.Code == clientapi.CodeDeviceReset:
			// The admin reset the device: this installation's key no
			// longer gives access (a node that has not dropped the old
			// credential yet still let the tunnel through).
			s.Status, s.UpdatedAt = clientapi.Status{State: clientapi.StateRevoked, Reason: clientapi.ReasonDeviceReset}, c.now().UTC()
			if err := c.saveLocked(s); err != nil {
				return "", err
			}
			return s.stateJSON(apiErr.Error())
		case isNextNode(err):
			// The tunnel works, but this node cannot serve the device.
			if refused == nil {
				refused = err
			}
			continue
		case errors.As(err, &apiErr):
			// The node answered: the device credentials work; no point
			// in asking again through the enrollment user.
			return "", &nodeRefused{err}
		case ctx.Err() != nil:
			return "", err
		default:
			if failed == nil {
				failed = err
			}
			continue
		}
		// Verified on a copy: a profile that does not verify leaves the
		// state as it was for the next node.
		next := *s
		next.RetiredRoots = append([][]byte(nil), s.RetiredRoots...)
		next.PendingRoots = append([]pendingRoot(nil), s.PendingRoots...)
		if p.ClusterID != rep.ClusterID() || p.RootChange != nil {
			err = next.acceptRootChange(view, &p, req.Nonce, c.now())
		} else {
			err = next.merge(&p, c.now())
		}
		if errors.Is(err, errRootChangePending) {
			// Remembered (persisted below), not followed yet; the next
			// node may confirm it or serve under the current root.
			s.PendingRoots, pending = next.PendingRoots, true
			continue
		}
		if err != nil {
			if rejected == nil {
				rejected = err
			}
			continue
		}
		if pending && p.RootChange == nil && p.ClusterID == rep.ClusterID() {
			if current == nil {
				current = &next
			}
			continue
		}
		*s = next
		if err := c.saveLocked(s); err != nil {
			return "", err
		}
		return s.stateJSON("")
	}
	if current != nil {
		// No second node confirmed: the profile under the current root,
		// with the announcement remembered.
		current.PendingRoots = s.PendingRoots
		*s = *current
		if err := c.saveLocked(s); err != nil {
			return "", err
		}
		return s.stateJSON("")
	}
	if pending {
		// A node announced a new root and no node served a profile under
		// the current one: the device keeps working under its root
		// without an error until a second node confirms (the announcing
		// node's tunnel works).
		if err := c.saveLocked(s); err != nil {
			return "", err
		}
		return s.stateJSON("")
	}
	answered := func() error {
		if rejected != nil {
			return rejected
		}
		if refused != nil {
			return &nodeRefused{refused}
		}
		return nil
	}
	if failed == nil {
		return "", answered()
	}
	out, err := c.statusFallback(ctx, s, key, view, failed, timeout)
	if err != nil {
		if e := answered(); e != nil {
			return "", e
		}
	}
	return out, err
}

// saveLocked saves the state a refresh worked on; the pinned server is
// the one on disk (SetPinned may have changed it meanwhile).
func (c *Client) saveLocked(s *stored) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, err := c.load(); err == nil {
		s.Pinned = cur.Pinned
	}
	return c.save(s)
}

// nodeRefused: the node got a request through the device's own tunnel and
// refused it.
type nodeRefused struct{ err error }

func (e *nodeRefused) Error() string { return "client: profile: " + e.err.Error() }
func (e *nodeRefused) Unwrap() error { return e.err }

// NodeAnswered reports whether err is the node refusing a request that
// reached it through the device's own tunnel (so the tunnel works).
func NodeAnswered(err error) bool {
	var n *nodeRefused
	return errors.As(err, &n)
}

// statusFallback asks for the status through the enrollment user after
// the device's own tunnel failed with cause: each node in turn, the last
// working one first, through a temporary tunnel to it.
//
// A node that refuses (it does not know the enrollment, is another node)
// or cannot be reached sends it on to the next. Lost access (paused,
// revoked, ...) from any node is the answer: the device's tunnels failed,
// and a node that still says "active" most likely has not received the
// change yet (a node that had would have dropped the credential). Only if
// every node that answered says "active" is it a connection problem.
func (c *Client) statusFallback(ctx context.Context, s *stored, key ed25519.PrivateKey, view *model.View, cause error, timeout time.Duration) (string, error) {
	ep, nodeIDs, err := engineProfile(view, s.DeviceID, true, s.lastWorking())
	if err != nil {
		return "", fmt.Errorf("client: device tunnel failed (%v) and no enrollment user to ask why: %w", cause, err)
	}
	// Why no node answered: every node's error, so the telling one (for
	// example "request time is off" from the node that knows the device)
	// is not hidden behind the refusal of a node that does not.
	var why nodeErrors
	active := false
	for i, id := range nodeIDs {
		req := clientapi.NewRequest(clientapi.MethodStatus, s.clusterID(), id, s.DeviceID, c.now())
		req.Sign(key)
		var st clientapi.StatusResponse
		if err := c.call(ctx, single(ep, i), clientapi.PathStatus, req, &st, timeout); err != nil {
			why = append(why, nodeError{id, err})
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if st.DeviceID != s.DeviceID {
			why = append(why, nodeError{id, errors.New("client: status for another device")})
			continue
		}
		if st.Status.State == clientapi.StateActive {
			active = true
			continue
		}
		s.Status, s.UpdatedAt = st.Status, c.now().UTC()
		if err := c.saveLocked(s); err != nil {
			return "", err
		}
		return s.stateJSON(cause.Error())
	}
	if !active {
		return "", fmt.Errorf("client: device tunnel failed (%v); status through the enrollment user failed too: %w", cause, why)
	}
	s.Status, s.UpdatedAt = clientapi.Status{State: clientapi.StateActive}, c.now().UTC()
	if err := c.saveLocked(s); err != nil {
		return "", err
	}
	// Access is on but the tunnel failed: a real connection problem.
	return "", fmt.Errorf("client: device tunnel failed although access is active: %w", cause)
}

// nodeError is one node's failure.
type nodeError struct {
	node string
	err  error
}

// nodeErrors are the failures of several nodes, in the order asked. With
// one node the message is that node's error alone; errors.As and
// errors.Is see every node's error.
type nodeErrors []nodeError

func (e nodeErrors) Error() string {
	if len(e) == 1 {
		return e[0].err.Error()
	}
	parts := make([]string, len(e))
	for i, x := range e {
		parts[i] = "node " + x.node + ": " + x.err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e nodeErrors) Unwrap() []error {
	out := make([]error, len(e))
	for i, x := range e {
		out[i] = x.err
	}
	return out
}

// State returns the stored state (JSON) without contacting a node.
func (c *Client) State() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return "", err
	}
	return s.stateJSON("")
}

// EngineProfile returns the engine profile (JSON, see package profile)
// with the device's credentials, from the verified records, and the
// compiled routing of the access's settings (routing.go) and the
// network's rules (network.go).
func (c *Client) EngineProfile() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return "", err
	}
	rep, err := s.replica()
	if err != nil {
		return "", err
	}
	view, _ := model.NewView(rep)
	p, _, err := engineProfile(view, s.DeviceID, false, s.lastWorking())
	if err != nil {
		return "", err
	}
	p.Routing = c.engineRoutingLocked(networkRulesOf(rep, view))
	if p.Validate() != nil {
		p.Routing = profile.Routing{} // not expected: compiled rules are valid
	}
	b, err := p.JSON()
	return string(b), err
}

func (s *stored) clusterID() string { return string(state.KeyIDOf(s.RootKey)) }

// lastWorking is the last working node; for a state file of an older
// version, the node that served the last profile.
func (s *stored) lastWorking() string {
	if s.LastNode != "" {
		return s.LastNode
	}
	return s.NodeID
}

// replica re-verifies the stored records under the stored root.
func (s *stored) replica() (*state.Replica, error) {
	if len(s.RootKey) != ed25519.PublicKeySize {
		return nil, errors.New("client: corrupt state: root key")
	}
	rep := state.NewReplica(s.RootKey)
	if _, errs := rep.ApplyAll(s.Records); len(errs) > 0 {
		return nil, fmt.Errorf("client: stored records do not verify: %v", errs[0])
	}
	return rep, nil
}

// merge verifies a profile under the stored root and folds it into the
// stored records. Records merge last-writer-wins, so a node cannot roll a
// record back to an older signed version this device has seen.
func (s *stored) merge(p *clientapi.Profile, now time.Time) error {
	if p.ClusterID != s.clusterID() || !bytes.Equal(p.RootKey, s.RootKey) {
		return errors.New("client: profile for another cluster")
	}
	rep, err := s.replica()
	if err != nil {
		return err
	}
	if _, errs := rep.ApplyAll(p.Records); len(errs) > 0 {
		return fmt.Errorf("client: profile record does not verify: %v", errs[0])
	}
	return s.adopt(rep, p, now)
}

// adopt takes the verified replica and the node's observations.
func (s *stored) adopt(rep *state.Replica, p *clientapi.Profile, now time.Time) error {
	if p.DeviceID != s.DeviceID {
		return errors.New("client: profile for another device")
	}
	view, _ := model.NewView(rep)
	if _, ok := view.Nodes[p.NodeID]; !ok {
		return errors.New("client: profile served by a node no admin signed")
	}
	if _, ok := view.Devices[s.DeviceID]; !ok {
		if d, ok := rep.Get(model.KindDevice, s.DeviceID); !ok || !d.Deleted {
			return errors.New("client: profile lacks the device record")
		}
	}
	s.Records = rep.Records()
	s.NodeID, s.Usage, s.Status, s.UpdatedAt = p.NodeID, p.Usage, p.Status, now.UTC()
	// The node served the device's own request (or its enrollment): it
	// works for this device.
	s.LastNode = p.NodeID
	return nil
}

// acceptRootChange follows a node to a new root key (root recovery,
// docs/ARCHITECTURE.md 5.5). The statement must be signed by the node key
// of the serving node as known from records verified under the current
// root, cover this request's nonce, name a root this device never left,
// and the new records must keep that node with the same key and this
// device. Profiles signed by the old root fail afterwards: the old root is
// retired.
//
// With two or more active nodes under the current root (docs/M3.md, 12.3)
// one node's statement is not enough: it is remembered (errRootChangePending)
// and the change is followed when another node known under the current
// root announces the same root. With one active node, as before.
func (s *stored) acceptRootChange(known *model.View, p *clientapi.Profile, nonce []byte, now time.Time) error {
	rc := p.RootChange
	if rc == nil {
		return errors.New("client: profile for another cluster without a root change")
	}
	node, ok := known.Nodes[rc.NodeID]
	if !ok || rc.NodeID != p.NodeID {
		return errors.New("client: root change from an unknown node")
	}
	if !rc.Verify(node.NodeKey, nonce) {
		return errors.New("client: root change signature does not verify")
	}
	if !bytes.Equal(rc.RootKey, p.RootKey) || string(state.KeyIDOf(rc.RootKey)) != p.ClusterID {
		return errors.New("client: root change does not match the profile")
	}
	if bytes.Equal(rc.RootKey, s.RootKey) {
		return errors.New("client: root change to the current root")
	}
	for _, r := range s.RetiredRoots {
		if bytes.Equal(r, rc.RootKey) {
			return errors.New("client: root change back to a retired root")
		}
	}
	rep := state.NewReplica(rc.RootKey)
	if _, errs := rep.ApplyAll(p.Records); len(errs) > 0 {
		return fmt.Errorf("client: record under the new root does not verify: %v", errs[0])
	}
	view, _ := model.NewView(rep)
	if n, ok := view.Nodes[rc.NodeID]; !ok || !bytes.Equal(n.NodeKey, node.NodeKey) {
		return errors.New("client: the new root does not keep the announcing node")
	}
	if _, ok := view.Devices[s.DeviceID]; !ok {
		return errors.New("client: the new root does not keep this device")
	}
	if activeNodes(known) >= 2 && !s.confirmsRoot(known, rc.NodeID, rc.RootKey) {
		s.notePendingRoot(rc.NodeID, rc.RootKey, now)
		return errRootChangePending
	}
	s.PendingRoots = nil
	s.RetiredRoots = append(s.RetiredRoots, s.RootKey)
	s.RootKey = append([]byte{}, rc.RootKey...)
	t := now.UTC()
	s.RootChanged = &t
	return s.adopt(rep, p, now)
}

// activeNodes counts the active nodes with VLESS of a view.
func activeNodes(v *model.View) int {
	n := 0
	for _, x := range v.Nodes {
		if x.Status == model.NodeActive && x.VLESS != nil {
			n++
		}
	}
	return n
}

// confirmsRoot reports whether another node known under the current root
// than node has announced root.
func (s *stored) confirmsRoot(known *model.View, node string, root []byte) bool {
	for _, pr := range s.PendingRoots {
		if pr.NodeID != node && bytes.Equal(pr.RootKey, root) && known.Nodes[pr.NodeID] != nil {
			return true
		}
	}
	return false
}

// notePendingRoot remembers node's announcement of root (replacing its
// earlier one), keeping at most maxPendingRoots, the newest.
func (s *stored) notePendingRoot(node string, root []byte, now time.Time) {
	out := []pendingRoot{{RootKey: append([]byte{}, root...), NodeID: node, At: now.UTC()}}
	for _, pr := range s.PendingRoots {
		if pr.NodeID != node && len(out) < maxPendingRoots {
			out = append(out, pr)
		}
	}
	s.PendingRoots = out
}

func (s *stored) stateJSON(lastErr string) (string, error) {
	rep, err := s.replica()
	if err != nil {
		return "", err
	}
	v, _ := model.NewView(rep)
	st := State{ClusterID: rep.ClusterID(), ClusterName: v.ClusterName, DeviceID: s.DeviceID, Status: s.Status,
		Usage: s.Usage, UpdatedAt: s.UpdatedAt, RootChangedAt: s.RootChanged, LastError: lastErr, Nodes: []NodeInfo{}}
	if d := v.Devices[s.DeviceID]; d != nil {
		st.DeviceName = d.Name
		if cl := v.Clients[d.ClientID]; cl != nil {
			st.ClientName = cl.Name
			if pol, ok := v.PolicyOf(cl); ok {
				st.QuotaBytes, st.ExpiresAt = pol.QuotaBytes, pol.ExpiresAt
			}
		}
	}
	for _, id := range sortedNodes(v) {
		n := v.Nodes[id]
		st.Nodes = append(st.Nodes, NodeInfo{ID: id, Name: n.Name, Address: n.Address})
	}
	b, err := json.Marshal(st)
	return string(b), err
}

func sortedNodes(v *model.View) []string {
	var ids []string
	for id := range v.Nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// engineProfile builds the engine profile from verified records: active
// nodes first, then retiring ones (excluded nodes are not handed out),
// each group in node ID order, with the node first (the last working one;
// "" for none) moved to the front, and with the device's credential or,
// with enroll, the enrollment user's. It returns the node ID of each
// server, in order. The engine connects to the first server.
func engineProfile(v *model.View, deviceID string, enroll bool, first string) (*profile.Profile, []string, error) {
	var uuid string
	if enroll {
		if v.Cluster == nil || v.Cluster.Enrollment == nil {
			return nil, nil, errors.New("client: the cluster has no enrollment user")
		}
		uuid = v.Cluster.Enrollment.VLESSUUID
	} else {
		d := v.Devices[deviceID]
		if d == nil {
			return nil, nil, errors.New("client: the device is revoked")
		}
		uuid = d.VLESSUUID
	}
	p := &profile.Profile{Version: profile.Version, Name: v.ClusterName}
	var ids []string
	for _, status := range []string{model.NodeActive, model.NodeRetiring} {
		for _, id := range sortedNodes(v) {
			n := v.Nodes[id]
			if n.Status != status || n.VLESS == nil {
				continue
			}
			fp := n.VLESS.Fingerprint
			if fp == "" {
				fp = invite.DefaultFingerprint
			}
			p.Servers = append(p.Servers, profile.Server{ID: "vless:" + id, Name: n.Name, Protocol: profile.ProtocolVLESS,
				VLESS: &profile.VLESS{Address: n.Address, Port: n.VLESS.Port, UUID: uuid, Flow: profile.FlowVision,
					SNI: n.VLESS.SNI, Fingerprint: fp, PublicKey: n.VLESS.PublicKey, ShortID: n.VLESS.ShortIDs[0]}})
			ids = append(ids, id)
		}
	}
	if len(p.Servers) == 0 {
		return nil, nil, errors.New("client: no server to connect to")
	}
	for i, id := range ids {
		if id == first && i > 0 {
			srv := p.Servers[i]
			copy(p.Servers[1:i+1], p.Servers[:i])
			copy(ids[1:i+1], ids[:i])
			p.Servers[0], ids[0] = srv, id
			break
		}
	}
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	return p, ids, nil
}

// single is p with only its i-th server: a temporary tunnel goes to
// exactly the node the request names.
func single(p *profile.Profile, i int) *profile.Profile {
	q := *p
	q.Servers = []profile.Server{p.Servers[i]}
	return &q
}

// call opens a tunnel with the engine profile, makes one client API call
// through it and closes it. The engine connects to the profile's first
// server; callers pass a profile with only the node the request names.
func (c *Client) call(ctx context.Context, ep *profile.Profile, path string, req, out any, timeout time.Duration) error {
	pj, err := ep.JSON()
	if err != nil {
		return err
	}
	dial, stop, err := c.tunnel(string(pj))
	if err != nil {
		return err
	}
	defer stop()
	return c.callDial(ctx, dial, path, req, out, timeout)
}

func (c *Client) callDial(ctx context.Context, dial dialFunc, path string, req, out any, timeout time.Duration) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{
		// Always the service name through the tunnel, never a local
		// resolution.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, clientapi.ServiceAddr)
		},
		DisableKeepAlives: true,
		Proxy:             nil,
	}}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+clientapi.ServiceHost+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(hr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, clientapi.MaxResponseBody+1))
	if err != nil {
		return err
	}
	if len(data) > clientapi.MaxResponseBody {
		return errors.New("response too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e clientapi.Error
		if json.Unmarshal(data, &e) != nil || e.Code == "" {
			return fmt.Errorf("unexpected answer: %s", resp.Status)
		}
		return &e
	}
	return clientapi.DecodeStrict(bytes.NewReader(data), out)
}

// writeFile writes dir/name atomically with mode 0600.
func writeFile(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}
