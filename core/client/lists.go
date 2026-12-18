package client

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/nodeprobe"
	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/fetch"
	"kvn/core/routing/presets"
)

// Lists by URL and presets (docs/M5.md, 6.2 and 7). Their last good copy
// is kept in the client directory, shared by the accesses:
//
//	<client dir>/lists/<sha256 of the key>   sealed (cachedList)
//
// The key is "preset:<id>" or "url:<format> <URL>". A preset with a
// snapshot in the app (ru-direct, ru-blocked) works from it until a
// download is newer; a list by URL and ru-blocked-full work after their
// first download. Downloads go only through the tunnel (listTunnel): the
// running engine's dial, which the engine forces into the proxy outbound
// whatever the routing rules say, or temporary tunnels to the access's
// nodes; there is no other dialer here. A failed update keeps the last
// good copy. Nothing logs a URL: errors name the cause.

// Update periods and the age at which a list is "stale".
const (
	// URLEvery is how often a list by URL is updated (presets: their own).
	URLEvery = 24 * time.Hour
	// Jitter spreads updates over ±1 h of their period.
	Jitter = time.Hour
	// RetryAfter is the earliest retry after a failed update.
	RetryAfter = time.Hour
	// StaleAfter: a list not updated for this long is "stale" (it still
	// applies).
	StaleAfter = 14 * 24 * time.Hour
)

const cacheVersion = 1

// cachedSource is what is kept of one source: its validators.
type cachedSource struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

// cachedList is the last good copy of a list by URL or a preset, and how
// its last update went.
type cachedList struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	// Sources are the validators of each source, in the preset's order;
	// empty until the first successful download.
	Sources []cachedSource `json:"sources"`
	Domains []string       `json:"domains"`
	CIDRs   []string       `json:"cidrs"`
	// UpdatedAt: the content last changed; CheckedAt: the last successful
	// download (or "not modified"); AttemptAt: the last attempt.
	UpdatedAt time.Time    `json:"updated_at,omitzero"`
	CheckedAt time.Time    `json:"checked_at,omitzero"`
	AttemptAt time.Time    `json:"attempt_at,omitzero"`
	Failure   *ListFailure `json:"failure,omitempty"`
}

func (c *cachedList) loaded() bool { return !c.CheckedAt.IsZero() }

// ListFailure is why the last update of a list failed (the last good copy,
// if any, still applies).
type ListFailure struct {
	// Code: CodeNoTunnel, fetch.CodeRefused, fetch.CodeFailed,
	// "limit_exceeded", "list_invalid" or "cancelled".
	Code    string `json:"code"`
	Message string `json:"message"`
	// Limit, for limit_exceeded: which limit, the value and the limit.
	Limit *ListLimit `json:"limit,omitempty"`
	At    time.Time  `json:"at"`
}

// ListLimit is a limit a list exceeded.
type ListLimit struct {
	What  string `json:"what"`
	Value int    `json:"value"`
	Max   int    `json:"max"`
}

// CodeNoTunnel: no tunnel to any node of the access (the list was not
// downloaded; never directly instead).
const CodeNoTunnel = "server_unreachable"

// ErrNoTunnel: no node of the access could be reached for a download.
var ErrNoTunnel = errors.New("client: no node reachable for the download")

// listKey is the cache key of a list by URL or a preset ("" for a file).
func listKey(l routing.List) string {
	switch {
	case l.Preset != "":
		return "preset:" + l.Preset
	case l.URL != "":
		f := l.Format
		if f == "" {
			f = routing.FormatAuto
		}
		return "url:" + f + " " + l.URL
	}
	return ""
}

func keyFile(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// listFileName is the name a list's data has in the lists directory.
func listFileName(l routing.List) string {
	if k := listKey(l); k != "" {
		return keyFile(k)
	}
	return l.File
}

func (a *Accesses) listsDir() string { return filepath.Join(a.dir, ListsDir) }

// readCache reads the cached copy of key (nil, nil: none).
func readCache(data interface{ Read(string) ([]byte, error) }, dir, key string) (*cachedList, error) {
	b, err := data.Read(filepath.Join(dir, keyFile(key)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var c cachedList
	if json.Unmarshal(b, &c) != nil || c.Version != cacheVersion || c.Key != key {
		return nil, errors.New("client: cached list cannot be read")
	}
	return &c, nil
}

// cached is the cached copy of a list (nil if none or unreadable: a
// damaged copy is downloaded again).
func (c *Client) cached(l routing.List) *cachedList {
	k := listKey(l)
	if k == "" {
		return nil
	}
	cl, _ := readCache(c.data, c.listsPath(), k)
	return cl
}

// Content returns the content of a list of the settings (routing.ContentFunc):
// a stored file; a preset's newest copy (the download or the app's
// snapshot); a list by URL's last good download.
func (c *Client) Content(l routing.List) (*routing.Content, error) {
	switch l.Source() {
	case routing.SourceFile:
		return c.List(l.File)
	case routing.SourcePreset:
		p := presets.Get(l.Preset)
		if p == nil {
			return nil, &routing.ListError{Code: routing.ListUnknownPreset, Err: errors.New("routing: no such preset in this version")}
		}
		cl := c.cached(l)
		snap := p.Snapshot()
		switch {
		case cl != nil && cl.loaded() && (snap == nil || !cl.CheckedAt.Before(snap.Date)):
			return &routing.Content{Domains: cl.Domains, CIDRs: cl.CIDRs}, nil
		case snap != nil:
			return &snap.Content, nil
		}
		return nil, notLoaded(cl)
	}
	cl := c.cached(l)
	if cl == nil || !cl.loaded() {
		return nil, notLoaded(cl)
	}
	return &routing.Content{Domains: cl.Domains, CIDRs: cl.CIDRs}, nil
}

// notLoaded: a list without content; a limit its download exceeded is
// the reason.
func notLoaded(cl *cachedList) error {
	if cl != nil && cl.Failure != nil && cl.Failure.Limit != nil {
		l := cl.Failure.Limit
		return &profile.LimitError{What: l.What, N: l.Value, Max: l.Max, Key: l.What}
	}
	return &routing.ListError{Code: routing.ListNotLoaded, Err: errors.New("routing: list not downloaded yet")}
}

// ListInfo is the state of a list by URL or a preset for the screen.
type ListInfo struct {
	// UpdatedAt: the content in use is current as of then (the last
	// successful download, or the snapshot's date); zero if none.
	UpdatedAt time.Time
	// Snapshot: the content in use is the app's snapshot.
	Snapshot bool
	// Stale: not updated for StaleAfter (the copy still applies).
	Stale bool
	// Loading: a download runs now.
	Loading bool
	// Failure: the last update failed after the last success.
	Failure *ListFailure
}

// ListInfo returns the state of a list by URL or a preset (zero for a
// file).
func (a *Accesses) ListInfo(c *Client, l routing.List) ListInfo {
	k := listKey(l)
	if k == "" {
		return ListInfo{}
	}
	var out ListInfo
	cl := c.cached(l)
	if cl != nil {
		out.UpdatedAt, out.Failure = cl.CheckedAt, cl.Failure
	}
	if p := presets.Get(l.Preset); p != nil {
		if s := p.Snapshot(); s != nil && (cl == nil || !cl.loaded() || cl.CheckedAt.Before(s.Date)) {
			out.UpdatedAt, out.Snapshot = s.Date, true
		}
	}
	out.Stale = !out.UpdatedAt.IsZero() && a.now().Sub(out.UpdatedAt) > StaleAfter
	a.loadMu.Lock()
	out.Loading = a.loading[k] > 0
	a.loadMu.Unlock()
	return out
}

// every is how often a list is updated.
func every(l routing.List) time.Duration {
	if p := presets.Get(l.Preset); p != nil {
		return p.Every
	}
	return URLEvery
}

// Due reports whether a list by URL or a preset should be updated now:
// its period (±Jitter, fixed per list and copy) has passed since its
// copy, and not within RetryAfter of a failed attempt. A list without a
// copy is due at once.
func (a *Accesses) Due(c *Client, l routing.List) bool {
	k := listKey(l)
	if k == "" || presets.Get(l.Preset) == nil && l.Preset != "" {
		return false
	}
	info := a.ListInfo(c, l)
	now := a.now()
	if info.Failure != nil && now.Sub(info.Failure.At) < RetryAfter {
		return false
	}
	if info.UpdatedAt.IsZero() {
		return true
	}
	return !now.Before(info.UpdatedAt.Add(every(l) + jitter(k, info.UpdatedAt)))
}

// jitter is a fixed offset in [-Jitter, Jitter) for a list and its copy.
func jitter(key string, at time.Time) time.Duration {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", key, at.Unix())))
	n := binary.BigEndian.Uint64(sum[:8]) % uint64(2*Jitter)
	return time.Duration(n) - Jitter
}

// ListResult is how the update of one list went.
type ListResult struct {
	ID string
	// Updated: the content changed.
	Updated bool
	// Failure: the update failed (the last good copy stays).
	Failure *ListFailure
}

// UpdateOptions control an update of an access's lists.
type UpdateOptions struct {
	// All: every enabled list by URL and preset, not only those due.
	All bool
	// IDs: only these lists (empty: as All says).
	IDs []string
	// Engine is the running engine if it runs this access: downloads go
	// through its tunnel; nil: temporary tunnels to the access's nodes.
	Engine *engine.Engine
	// Started is told the lists about to be downloaded (none: not called).
	Started func(ids []string)
	// Progress is told the bytes of each list as they come.
	Progress func(id string, done, total int64)
	// Done is called when the downloads are over, before UpdateLists
	// returns (with nothing to download too).
	Done func()
}

// UpdateLists downloads the access's enabled lists by URL and presets
// that are due (or those UpdateOptions names), and the network's lists
// with a preset or a URL (their IDs are NetworkListPrefix + the network
// list's), through the tunnel, one at a time; updates of the app run one
// at a time. A failure keeps the last good copy and is recorded with the
// list.
func (a *Accesses) UpdateLists(ctx context.Context, c *Client, opts UpdateOptions) ([]ListResult, error) {
	if opts.Done != nil {
		defer opts.Done()
	}
	// One update at a time; what is due is decided under the lock, so two
	// schedules do not download the same list twice.
	a.updMu.Lock()
	defer a.updMu.Unlock()
	s, err := c.Routing()
	if err != nil {
		return nil, err
	}
	// The device's lists, then the network's (docs/M5.md, 4.2): a list
	// both have is downloaded once (the same cache key).
	all := slices.Clone(s.Lists)
	if nets, err := c.NetworkDownloads(); err == nil {
		all = append(all, nets...)
	}
	var todo []routing.List
	keys := map[string]bool{}
	for _, l := range all {
		if !l.Enabled || listKey(l) == "" || (l.Preset != "" && presets.Get(l.Preset) == nil) || keys[listKey(l)] {
			continue
		}
		switch {
		case len(opts.IDs) > 0:
			if !slices.Contains(opts.IDs, l.ID) {
				continue
			}
		case !opts.All && !a.Due(c, l):
			continue
		}
		keys[listKey(l)] = true
		todo = append(todo, l)
	}
	if len(todo) == 0 {
		return []ListResult{}, nil
	}
	a.markLoading(todo, 1)
	defer a.markLoading(todo, -1)
	if opts.Started != nil {
		ids := make([]string, len(todo))
		for i, l := range todo {
			ids[i] = l.ID
		}
		opts.Started(ids)
	}
	dial, check, stop, err := c.listTunnel(opts.Engine)
	if err != nil {
		return nil, err
	}
	defer stop()
	f := fetch.New(dial)
	f.RootCAs = a.roots
	out := make([]ListResult, 0, len(todo))
	nodeDown := false
	for _, l := range todo {
		var progress fetch.Progress
		if opts.Progress != nil {
			id := l.ID
			progress = func(done, total int64) { opts.Progress(id, done, total) }
		}
		var changed bool
		var fail *ListFailure
		if nodeDown {
			changed, fail = a.recordFailure(l, fmt.Errorf("%w (checked before)", ErrNoTunnel))
		} else {
			changed, fail = a.updateList(ctx, f, l, progress)
		}
		// A download that failed on the way: is it the source or the
		// tunnel? The node answers through it or not.
		if fail != nil && fail.Code == fetch.CodeFailed && ctx.Err() == nil && !check(ctx) {
			nodeDown = true
			changed, fail = a.recordFailure(l, fmt.Errorf("%w: %s", ErrNoTunnel, fail.Message))
		}
		out = append(out, ListResult{ID: l.ID, Updated: changed, Failure: fail})
	}
	return out, nil
}

// HoldLoading marks lists of c's settings as loading until release is
// called (a download about to start in the background).
func (a *Accesses) HoldLoading(c *Client, ids []string) (release func()) {
	s, err := c.Routing()
	if err != nil {
		return func() {}
	}
	all := slices.Clone(s.Lists)
	if nets, err := c.NetworkDownloads(); err == nil {
		all = append(all, nets...)
	}
	var ls []routing.List
	for _, l := range all {
		if slices.Contains(ids, l.ID) && listKey(l) != "" {
			ls = append(ls, l)
		}
	}
	a.markLoading(ls, 1)
	var once sync.Once
	return func() { once.Do(func() { a.markLoading(ls, -1) }) }
}

func (a *Accesses) markLoading(ls []routing.List, d int) {
	a.loadMu.Lock()
	defer a.loadMu.Unlock()
	if a.loading == nil {
		a.loading = map[string]int{}
	}
	for _, l := range ls {
		k := listKey(l)
		if a.loading[k] += d; a.loading[k] <= 0 {
			delete(a.loading, k)
		}
	}
}

// sourcesOf are the sources of a list by URL or a preset.
func sourcesOf(l routing.List) []presets.Source {
	if p := presets.Get(l.Preset); p != nil {
		return p.Sources
	}
	f := l.Format
	if f == "" {
		f = routing.FormatAuto
	}
	return []presets.Source{{URLs: []string{l.URL}, Format: f}}
}

// updateList downloads one list and stores it: the new content if a
// source changed (the others are downloaded again in full, so that the
// copy is one consistent whole), the time of the check if none did, the
// failure otherwise (the content stays).
func (a *Accesses) updateList(ctx context.Context, f *fetch.Fetcher, l routing.List, progress fetch.Progress) (bool, *ListFailure) {
	key := listKey(l)
	srcs := sourcesOf(l)
	old, _ := readCache(a.data, a.listsDir(), key)
	next := &cachedList{Version: cacheVersion, Key: key}
	if old != nil {
		*next = *old
	}
	now := a.now().UTC()
	next.AttemptAt = now
	fail := func(err error) (bool, *ListFailure) {
		next.Failure = failureOf(err, now)
		a.saveCache(next)
		return false, next.Failure
	}
	validators := func(i int) fetch.Request {
		if old != nil && old.loaded() && len(old.Sources) == len(srcs) {
			return fetch.Request{ETag: old.Sources[i].ETag, LastModified: old.Sources[i].LastModified}
		}
		return fetch.Request{}
	}
	bodies := make([][]byte, len(srcs))
	got := make([]cachedSource, len(srcs))
	changed := false
	for i, s := range srcs {
		r, used, err := getSource(ctx, f, s, validators(i), progress)
		if err != nil {
			return fail(err)
		}
		got[i] = cachedSource{URL: used, ETag: r.ETag, LastModified: r.LastModified}
		if !r.NotModified {
			bodies[i], changed = r.Body, true
		}
	}
	if !changed {
		next.Sources, next.CheckedAt, next.Failure = got, now, nil
		if err := a.saveCache(next); err != nil {
			return false, failureOf(err, now)
		}
		return false, nil
	}
	parts := make([]*routing.Content, len(srcs))
	for i, s := range srcs {
		if bodies[i] == nil {
			// Not modified while another source changed: take it in full.
			r, used, err := getSource(ctx, f, s, fetch.Request{}, progress)
			if err != nil {
				return fail(err)
			}
			bodies[i], got[i] = r.Body, cachedSource{URL: used, ETag: r.ETag, LastModified: r.LastModified}
		}
		c, err := s.Parse(bodies[i])
		if err != nil {
			return fail(err)
		}
		bodies[i] = nil
		parts[i] = c
	}
	m, _ := presets.Assemble(srcs, parts)
	if len(m.Domains)+len(m.CIDRs) == 0 {
		return fail(fmt.Errorf("%w: nothing usable after removing special names and networks", routing.ErrInvalid))
	}
	var cnt profile.Counts
	cnt.Add(m.Domains, m.CIDRs)
	if err := cnt.Check(); err != nil {
		return fail(err)
	}
	updated := old == nil || !old.loaded() || !slices.Equal(old.Domains, m.Domains) || !slices.Equal(old.CIDRs, m.CIDRs)
	next.Sources, next.Domains, next.CIDRs, next.CheckedAt, next.Failure = got, m.Domains, m.CIDRs, now, nil
	if updated {
		next.UpdatedAt = now
	}
	if err := a.saveCache(next); err != nil {
		return false, failureOf(err, now)
	}
	return updated, nil
}

// getSource downloads a source from its first URL that gives a good
// answer (the source, then its mirrors). The validators go to each: a
// mirror's own differ, and then it answers in full.
func getSource(ctx context.Context, f *fetch.Fetcher, s presets.Source, v fetch.Request, progress fetch.Progress) (*fetch.Response, string, error) {
	var first error
	for _, u := range s.URLs {
		req := v
		req.URL = u
		r, err := f.Get(ctx, req, progress)
		if err == nil && !r.NotModified {
			// A mirror's error page is not a list: try the next one.
			if _, perr := s.Parse(r.Body); perr != nil && len(s.URLs) > 1 {
				err = perr
			}
		}
		if err == nil {
			return r, u, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil || errors.Is(err, ErrNoTunnel) {
			break
		}
	}
	return nil, "", first
}

// recordFailure records a failed update of a list without downloading.
func (a *Accesses) recordFailure(l routing.List, err error) (bool, *ListFailure) {
	key := listKey(l)
	c, _ := readCache(a.data, a.listsDir(), key)
	if c == nil {
		c = &cachedList{Version: cacheVersion, Key: key}
	}
	now := a.now().UTC()
	c.AttemptAt, c.Failure = now, failureOf(err, now)
	a.saveCache(c)
	return false, c.Failure
}

func (a *Accesses) saveCache(c *cachedList) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	a.listMu.Lock()
	defer a.listMu.Unlock()
	if err := os.MkdirAll(a.listsDir(), 0o700); err != nil {
		return err
	}
	return a.data.Write(filepath.Join(a.listsDir(), keyFile(c.Key)), b)
}

// failureOf classifies a failed update.
func failureOf(err error, at time.Time) *ListFailure {
	f := &ListFailure{Code: fetch.CodeFailed, Message: err.Error(), At: at}
	var fe *fetch.Error
	var le *profile.LimitError
	switch {
	case errors.Is(err, ErrNoTunnel):
		f.Code = CodeNoTunnel
	case errors.As(err, &le):
		w, v, m := le.LimitInfo()
		f.Code, f.Limit = "limit_exceeded", &ListLimit{What: w, Value: v, Max: m}
	case errors.Is(err, routing.ErrInvalid):
		f.Code = "list_invalid"
	case errors.Is(err, context.Canceled):
		f.Code = "cancelled"
	case errors.As(err, &fe):
		f.Code = fe.Code
	}
	return f
}

// probeTimeout bounds the check that a node answers through a tunnel.
const probeTimeout = 5 * time.Second

// listTunnel is the only way out for list downloads: the running engine's
// dial (forced into the proxy outbound, whatever the routing rules say;
// the node resolves the name) if it runs this access, else a temporary
// tunnel, without routing rules, to the first of the access's nodes that
// answers through it. Without one the dial fails with ErrNoTunnel. check
// tells whether the node still answers through the tunnel (to tell a
// failed source from a failed tunnel).
func (c *Client) listTunnel(e *engine.Engine) (dial dialFunc, check func(ctx context.Context) bool, stop func(), err error) {
	if e != nil {
		check = func(ctx context.Context) bool {
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			_, err := nodeprobe.Through(ctx, e.DialContext)
			return err == nil
		}
		return e.DialContext, check, func() {}, nil
	}
	pj, err := c.EngineProfile()
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := profile.Parse([]byte(pj))
	if err != nil {
		return nil, nil, nil, err
	}
	p.Routing = profile.Routing{}
	t := &tunnels{open: c.tunnel, prof: p}
	return t.dial, t.check, t.close, nil
}

// tunnels is a temporary tunnel to the first node of a profile that
// answers through it, opened at the first dial.
type tunnels struct {
	open   tunnelFunc
	prof   *profile.Profile
	mu     sync.Mutex
	tried  bool
	cur    dialFunc
	stop   func()
	reason error
}

func (t *tunnels) find(ctx context.Context) (dialFunc, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tried {
		if t.cur == nil {
			return nil, t.reason
		}
		return t.cur, nil
	}
	t.tried = true
	last := errors.New("no server")
	for i := range t.prof.Servers {
		pj, err := single(t.prof, i).JSON()
		if err != nil {
			last = err
			continue
		}
		d, stop, err := t.open(string(pj))
		if err != nil {
			last = err
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		_, err = nodeprobe.Through(pctx, d)
		cancel()
		if err != nil {
			stop()
			last = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		t.cur, t.stop = d, stop
		return d, nil
	}
	t.reason = fmt.Errorf("%w: %w", ErrNoTunnel, last)
	return nil, t.reason
}

func (t *tunnels) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d, err := t.find(ctx)
	if err != nil {
		return nil, err
	}
	return d(ctx, network, addr)
}

func (t *tunnels) check(ctx context.Context) bool {
	d, err := t.find(ctx)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	_, err = nodeprobe.Through(ctx, d)
	return err == nil
}

func (t *tunnels) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stop != nil {
		t.stop()
		t.cur, t.stop = nil, nil
	}
}
