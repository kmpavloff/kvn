package kvncore

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvn/core/internal/fakenode"
	"kvn/internal/adminops"
	"kvn/internal/model"
)

// event is a decoded event.
type event struct {
	Seq  uint64          `json:"seq"`
	Type string          `json:"type"`
	Time time.Time       `json:"time"`
	Data json.RawMessage `json:"data"`
	Raw  string          `json:"-"`
}

// recorder is an EventListener keeping every event.
type recorder struct {
	t      *testing.T
	mu     sync.Mutex
	events []event
	notify chan struct{}
}

func newRecorder(t *testing.T) *recorder { return &recorder{t: t, notify: make(chan struct{}, 1)} }

func (r *recorder) OnEvent(s string) {
	var e event
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		r.t.Errorf("bad event %q: %v", s, err)
		return
	}
	e.Raw = s
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

// clear forgets the events so far.
func (r *recorder) clear() {
	r.mu.Lock()
	r.events = nil
	r.mu.Unlock()
}

func (r *recorder) all() []event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]event(nil), r.events...)
}

// wait returns the first event matching pred, waiting up to timeout.
func (r *recorder) wait(timeout time.Duration, pred func(event) bool) event {
	r.t.Helper()
	deadline := time.After(timeout)
	for {
		for _, e := range r.all() {
			if pred(e) {
				return e
			}
		}
		select {
		case <-r.notify:
		case <-deadline:
			r.t.Fatalf("no matching event within %s; got %d events", timeout, len(r.all()))
		}
	}
}

func opEvent(typ, id string) func(event) bool {
	return func(e event) bool {
		if e.Type != typ {
			return false
		}
		var d struct {
			ID string `json:"operation_id"`
		}
		json.Unmarshal(e.Data, &d)
		return d.ID == id
	}
}

func newKey() []byte {
	k := make([]byte, 32)
	rand.Read(k)
	return k
}

// agentDir holds a gzip-compressed fake agent binary.
func agentDir(t *testing.T) string {
	dir := t.TempDir()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte("fake kvn-agent for arm64"))
	zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "kvn-agent-linux-arm64.gz"), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

type testCore struct {
	*Core
	t   *testing.T
	rec *recorder
	dir string
}

// openCore opens a core in dir wired to the in-process node.
func openCore(t *testing.T, dir string, key []byte, node *fakenode.Node, agents string) *testCore {
	t.Helper()
	rec := newRecorder(t)
	cfg, _ := json.Marshal(config{BaseDir: dir, AgentDir: agents})
	c, err := Open(string(cfg), key, rec)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if node != nil {
		c.nets.setSetup(func(a *adminops.Admin) {
			a.Provision = node.Provision
			a.Connect = node.Connect
		})
		c.accesses.SetTunnel(node.Tunnel)
	}
	tc := &testCore{Core: c, t: t, rec: rec, dir: dir}
	t.Cleanup(c.Close)
	return tc
}

// admin is the active managed network's Admin.
func (c *Core) admin() *adminops.Admin {
	_, a, err := c.nets.active()
	if err != nil {
		panic(err)
	}
	return a
}

type envelope struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Log []string `json:"log"`
}

func (c *testCore) call(method string, req any) (envelope, string) {
	c.t.Helper()
	var raw string
	switch r := req.(type) {
	case nil:
		raw = ""
	case string:
		raw = r
	default:
		b, _ := json.Marshal(r)
		raw = string(b)
	}
	resp := c.Call(method, raw)
	var env envelope
	if err := json.Unmarshal([]byte(resp), &env); err != nil {
		c.t.Fatalf("%s: response is not JSON: %q", method, resp)
	}
	if (env.Error == nil) == (env.Result == nil) {
		c.t.Fatalf("%s: envelope must have exactly one of result and error: %s", method, resp)
	}
	return env, resp
}

// must calls a method that must succeed and decodes its result into out.
func (c *testCore) must(method string, req any, out any) {
	c.t.Helper()
	env, resp := c.call(method, req)
	if env.Error != nil {
		c.t.Fatalf("%s: %s", method, resp)
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			c.t.Fatalf("%s: result %s: %v", method, env.Result, err)
		}
	}
}

// fails calls a method that must fail with code.
func (c *testCore) fails(method string, req any, code string) string {
	c.t.Helper()
	env, resp := c.call(method, req)
	if env.Error == nil || env.Error.Code != code {
		c.t.Fatalf("%s: want error %s, got %s", method, code, resp)
	}
	return env.Error.Message
}

// runOp starts an operation and waits for its end event.
func (c *testCore) runOp(method string, req any, timeout time.Duration) (string, event) {
	c.t.Helper()
	var started struct {
		ID string `json:"operation_id"`
	}
	c.must(method, req, &started)
	if started.ID == "" {
		c.t.Fatalf("%s: no operation id", method)
	}
	end := c.rec.wait(timeout, func(e event) bool {
		return opEvent("operation.done", started.ID)(e) || opEvent("operation.failed", started.ID)(e)
	})
	return started.ID, end
}

type opEnd struct {
	ID     string          `json:"operation_id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeEnd(t *testing.T, e event) opEnd {
	var o opEnd
	if err := json.Unmarshal(e.Data, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// opEvents returns the events of one operation, in order.
func opEvents(evs []event, id string) []event {
	var out []event
	for _, e := range evs {
		var d struct {
			ID string `json:"operation_id"`
		}
		json.Unmarshal(e.Data, &d)
		if d.ID == id {
			out = append(out, e)
		}
	}
	return out
}

type clusterInfo struct {
	Initialized bool   `json:"initialized"`
	Name        string `json:"name"`
	ID          string `json:"id"`
	AdminKey    string `json:"admin_key"`
	Root        bool   `json:"root"`
	Servers     int    `json:"servers"`
	Clients     int    `json:"clients"`
	Devices     int    `json:"devices"`
}

type deviceInfo struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	EnrolledAt      *time.Time `json:"enrolled_at"`
	InviteExpiresAt *time.Time `json:"invite_expires_at"`
	Allowed         bool       `json:"allowed"`
	BlockReason     string     `json:"block_reason"`
}

type profileState struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	DeviceID    string `json:"device_id"`
	ClientName  string `json:"client_name"`
	Status      struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
	} `json:"status"`
	Usage struct {
		DeviceUp   uint64 `json:"device_up"`
		DeviceDown uint64 `json:"device_down"`
	} `json:"usage"`
	LastError string `json:"last_error"`
}

// The whole admin flow through Call against an in-process node: create
// the cluster, add the server (events), add a client and devices, hand out
// an invite, accept it in a second core (the client app), see enrollment
// and usage, pause, resume, revoke; state survives a reopen and needs the
// right storage key.
func TestAdminFlow(t *testing.T) {
	node := fakenode.New(t)
	agents := agentDir(t)
	keyA := newKey()
	dirA := filepath.Join(t.TempDir(), "admin-app")
	a := openCore(t, dirA, keyA, node, agents)

	var ci clusterInfo
	a.must("cluster.state", nil, &ci)
	if ci.Initialized {
		t.Fatal("new core has a cluster")
	}
	a.fails("client.list", nil, "not_initialized")
	a.fails("server.add", map[string]any{"host": "vps.example", "password": "x"}, "not_initialized")
	a.fails("cluster.create", map[string]any{"name": " "}, "bad_request")
	a.must("cluster.create", map[string]any{"name": "fam"}, &ci)
	if !ci.Initialized || ci.Name != "fam" || !ci.Root || ci.ID == "" {
		t.Fatalf("cluster: %+v", ci)
	}

	// server.add: an operation with step events, in order.
	id, end := a.runOp("server.add", map[string]any{"operation_id": "add-1", "host": "vps.example", "password": "pw-not-checked-here", "name": "vps1"}, 30*time.Second)
	if id != "add-1" || end.Type != "operation.done" {
		t.Fatalf("server.add: %s %s", id, end.Raw)
	}
	var added struct {
		Name     string   `json:"name"`
		NodeID   string   `json:"node_id"`
		Existing bool     `json:"existing"`
		Warnings []string `json:"warnings"`
		HostKey  string   `json:"host_key"`
	}
	json.Unmarshal(decodeEnd(t, end).Result, &added)
	nodeID := node.Agent().Identity().NodeID()
	if added.NodeID != nodeID || added.Name != "vps1" || added.Warnings == nil || !strings.HasPrefix(added.HostKey, "SHA256:") {
		t.Fatalf("server.add result: %s", end.Raw)
	}
	evs := opEvents(a.rec.all(), "add-1")
	if evs[0].Type != "operation.started" || evs[len(evs)-1].Type != "operation.done" {
		t.Fatalf("operation events: first %s, last %s", evs[0].Type, evs[len(evs)-1].Type)
	}
	var steps []string
	sawTOFU := false
	for i, e := range evs {
		if i > 0 && e.Seq <= evs[i-1].Seq {
			t.Fatal("event seq not increasing")
		}
		if e.Type != "operation.progress" {
			continue
		}
		var p struct {
			Step *struct{ Step, Status string } `json:"step"`
			Log  string                         `json:"log"`
		}
		json.Unmarshal(e.Data, &p)
		if p.Step != nil {
			steps = append(steps, p.Step.Step+":"+p.Step.Status)
		}
		sawTOFU = sawTOFU || strings.HasPrefix(p.Log, "trusting host key SHA256:")
	}
	var want []string
	for _, s := range fakenode.Steps {
		want = append(want, s+":running", s+":done")
	}
	if strings.Join(steps, ",") != strings.Join(want, ",") || !sawTOFU {
		t.Fatalf("steps %v (trust on first use logged: %v)", steps, sawTOFU)
	}
	var op struct {
		State  string          `json:"state"`
		Result json.RawMessage `json:"result"`
	}
	a.must("operation.get", map[string]any{"operation_id": "add-1"}, &op)
	if op.State != "done" || !bytes.Contains(op.Result, []byte(nodeID)) {
		t.Fatalf("operation.get: %+v", op)
	}
	var servers struct {
		Servers []struct {
			Name    string `json:"name"`
			Status  string `json:"status"`
			NodeID  string `json:"node_id"`
			HostKey string `json:"host_key"`
		} `json:"servers"`
	}
	a.must("server.list", nil, &servers)
	if len(servers.Servers) != 1 || servers.Servers[0].Status != model.NodeActive || servers.Servers[0].HostKey != added.HostKey ||
		servers.Servers[0].NodeID != nodeID {
		t.Fatalf("server.list: %+v", servers)
	}
	var status struct {
		Servers []struct {
			Name    string `json:"name"`
			Problem string `json:"problem"`
			Health  *struct {
				NodeID string `json:"node_id"`
			} `json:"health"`
		} `json:"servers"`
	}
	a.must("server.status", nil, &status)
	if len(status.Servers) != 1 || status.Servers[0].Problem != "" || status.Servers[0].Health.NodeID != nodeID {
		t.Fatalf("server.status: %+v", status)
	}

	// Client and devices.
	var cl struct {
		ID, Name, Status string
	}
	a.must("client.add", map[string]any{"name": "alice", "quota_bytes": 50e9, "max_devices": 2}, &cl)
	if cl.Status != model.ClientActive || !strings.HasPrefix(cl.ID, "c-") {
		t.Fatalf("client.add: %+v", cl)
	}
	var phone struct {
		DeviceID string `json:"device_id"`
		Links    []any  `json:"links"`
		Invite   *struct {
			Link      string    `json:"link"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"invite"`
	}
	env, _ := a.call("device.add", map[string]any{"client": "alice", "name": "phone", "invite": true, "invite_ttl_sec": 7200})
	if env.Error != nil {
		t.Fatal(env.Error.Message)
	}
	json.Unmarshal(env.Result, &phone)
	if phone.Invite == nil || !strings.HasPrefix(phone.Invite.Link, "kvn://i/") || len(phone.Links) != 0 ||
		time.Until(phone.Invite.ExpiresAt) > 2*time.Hour || time.Until(phone.Invite.ExpiresAt) < 119*time.Minute {
		t.Fatalf("device.add invite: %s", env.Result)
	}
	if len(env.Log) == 0 || !strings.Contains(strings.Join(env.Log, "\n"), "delivered to 1 of 1 servers") {
		t.Fatalf("device.add log: %v", env.Log)
	}
	var router struct {
		DeviceID string `json:"device_id"`
		Links    []struct {
			URL, Server string
		} `json:"links"`
	}
	a.must("device.add", map[string]any{"client": "alice", "name": "router", "type": "router"}, &router)
	if len(router.Links) != 1 || !strings.HasPrefix(router.Links[0].URL, "vless://") || router.Links[0].Server != "vps1" {
		t.Fatalf("device.add static: %+v", router)
	}
	a.fails("device.add", map[string]any{"client": "alice", "name": "third"}, "device_limit")
	var links struct {
		Links []struct{ URL string } `json:"links"`
	}
	a.must("device.links", map[string]any{"device": "router"}, &links)
	if len(links.Links) != 1 || links.Links[0].URL != router.Links[0].URL {
		t.Fatalf("device.links: %+v", links)
	}
	var devs struct {
		Devices []deviceInfo `json:"devices"`
	}
	a.must("device.list", map[string]any{"client": "alice"}, &devs)
	if len(devs.Devices) != 2 {
		t.Fatalf("device.list: %+v", devs)
	}
	for _, d := range devs.Devices {
		if !d.Allowed || d.EnrolledAt != nil || (d.Name == "phone") != (d.InviteExpiresAt != nil) {
			t.Fatalf("device before enrollment: %+v", d)
		}
	}

	// The client app (a second core, own directory and key) accepts the
	// invite.
	b := openCore(t, filepath.Join(t.TempDir(), "client-app"), newKey(), node, "")
	b.fails("profile.state", nil, "not_enrolled")
	b.fails("profile.accept", map[string]any{"link": "kvn://i/AAAA"}, "invite_invalid")
	var inspected struct {
		ClusterID string `json:"cluster_id"`
		DeviceID  string `json:"device_id"`
		Expired   bool   `json:"expired"`
		Nodes     []struct {
			Address string `json:"address"`
		} `json:"nodes"`
	}
	b.must("profile.inspect", map[string]any{"link": phone.Invite.Link}, &inspected)
	if inspected.ClusterID != ci.ID || inspected.DeviceID != phone.DeviceID || inspected.Expired || len(inspected.Nodes) != 1 || inspected.Nodes[0].Address != "vps.example" {
		t.Fatalf("profile.inspect: %+v", inspected)
	}
	var ps profileState
	b.must("profile.accept", map[string]any{"link": phone.Invite.Link}, &ps)
	if ps.DeviceID != phone.DeviceID || ps.Status.State != "active" || ps.ClientName != "alice" {
		t.Fatalf("profile.accept: %+v", ps)
	}
	b.rec.wait(5*time.Second, func(e event) bool { return e.Type == "profile.changed" })
	// The same link again (a retry after a lost answer) updates the same
	// access with the same key: the node gives the same answer.
	b.must("profile.accept", map[string]any{"link": phone.Invite.Link}, &ps)
	var pl struct {
		Accesses []json.RawMessage `json:"accesses"`
	}
	if b.must("profile.list", nil, &pl); len(pl.Accesses) != 1 || ps.DeviceID != phone.DeviceID {
		t.Fatalf("accept again: %d accesses, %+v", len(pl.Accesses), ps)
	}
	// A third app with the same link: the invite is used.
	c3 := openCore(t, filepath.Join(t.TempDir(), "thief"), newKey(), node, "")
	c3.fails("profile.accept", map[string]any{"link": phone.Invite.Link}, "invite_used")

	a.must("device.list", nil, &devs)
	for _, d := range devs.Devices {
		if d.Name == "phone" && d.EnrolledAt == nil {
			t.Fatalf("enrollment not visible to the admin: %+v", d)
		}
	}
	a.fails("device.invite", map[string]any{"device": "phone"}, "device_enrolled")

	// Usage counted by the node is visible to the admin and in the profile.
	node.Xray.AddTraffic(phone.DeviceID, 1000, 2_000_000)
	node.Tick()
	var usage struct {
		Period string `json:"period"`
		Rows   []struct {
			DeviceID   string `json:"device_id"`
			DeviceName string `json:"device_name"`
			ClientName string `json:"client_name"`
			Node       string `json:"node"`
			Up         uint64 `json:"up"`
			Down       uint64 `json:"down"`
		} `json:"rows"`
	}
	a.must("usage.list", nil, &usage)
	if len(usage.Rows) != 1 || usage.Rows[0].DeviceID != phone.DeviceID || usage.Rows[0].Up+usage.Rows[0].Down != 2_001_000 ||
		usage.Rows[0].Node != "vps1" || usage.Rows[0].ClientName != "alice" {
		t.Fatalf("usage.list: %+v", usage)
	}
	var clients struct {
		Clients []struct {
			Name       string `json:"name"`
			UsedBytes  uint64 `json:"used_bytes"`
			QuotaBytes uint64 `json:"quota_bytes"`
			MaxDevices int    `json:"max_devices"`
			Devices    int    `json:"devices"`
		} `json:"clients"`
	}
	a.must("client.list", nil, &clients)
	if len(clients.Clients) != 1 || clients.Clients[0].UsedBytes != 2_001_000 || clients.Clients[0].QuotaBytes != 50e9 ||
		clients.Clients[0].MaxDevices != 2 || clients.Clients[0].Devices != 2 {
		t.Fatalf("client.list: %+v", clients)
	}
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "active" || ps.Usage.DeviceUp+ps.Usage.DeviceDown != 2_001_000 {
		t.Fatalf("profile.refresh: %+v", ps)
	}

	// Reset (the app was reinstalled): a new invite for the enrolled
	// device. The old installation learns that access moved; a new one
	// takes over the same device, with its traffic.
	var reinv struct {
		DeviceID           string     `json:"device_id"`
		Link               string     `json:"link"`
		Reset              bool       `json:"reset"`
		ReplacedEnrolledAt *time.Time `json:"replaced_enrolled_at"`
	}
	env, _ = a.call("device.invite", map[string]any{"device": "phone", "reset": true})
	if env.Error != nil {
		t.Fatal(env.Error.Message)
	}
	json.Unmarshal(env.Result, &reinv)
	if reinv.DeviceID != phone.DeviceID || !reinv.Reset || reinv.ReplacedEnrolledAt == nil || reinv.Link == phone.Invite.Link ||
		!strings.Contains(strings.Join(env.Log, "\n"), "no longer has access") {
		t.Fatalf("device.invite reset: %s %v", env.Result, env.Log)
	}
	node.Tick()
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "revoked" || ps.Status.Reason != "device_reset" {
		t.Fatalf("old installation after the reset: %+v", ps)
	}
	b2 := openCore(t, filepath.Join(t.TempDir(), "reinstalled"), newKey(), node, "")
	ps = profileState{}
	b2.must("profile.accept", map[string]any{"link": reinv.Link}, &ps)
	if ps.DeviceID != phone.DeviceID || ps.Status.State != "active" || ps.Usage.DeviceUp+ps.Usage.DeviceDown != 2_001_000 {
		t.Fatalf("reinstalled app: %+v", ps)
	}
	a.must("client.list", nil, &clients)
	if clients.Clients[0].UsedBytes != 2_001_000 || clients.Clients[0].Devices != 2 {
		t.Fatalf("client after the reset: %+v", clients)
	}
	b = b2

	// Pause: the node unloads the device; the client app learns why
	// through the enrollment user.
	a.must("client.pause", map[string]any{"client": "alice"}, &cl)
	if cl.Status != model.ClientPaused {
		t.Fatalf("client.pause: %+v", cl)
	}
	node.Tick()
	if node.Xray.Loaded(phone.DeviceID) {
		t.Fatal("paused device still loaded")
	}
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "paused" || ps.Status.Reason != "client_paused" || ps.LastError == "" {
		t.Fatalf("profile while paused: %+v", ps)
	}
	a.must("device.list", nil, &devs)
	for _, d := range devs.Devices {
		if d.Allowed || d.BlockReason == "" {
			t.Fatalf("device of a paused client: %+v", d)
		}
	}
	a.must("client.resume", map[string]any{"client": "alice"}, &cl)
	node.Tick()
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "active" || ps.LastError != "" {
		t.Fatalf("profile after resume: %+v", ps)
	}

	// Limits, revocation.
	a.must("client.set", map[string]any{"client": "alice", "expires_at": "2030-01-31"}, nil)
	a.fails("client.set", map[string]any{"client": "alice"}, "bad_request")
	a.fails("client.set", map[string]any{"client": "alice", "expires_at": "soon"}, "bad_request")
	var revoked struct {
		DeviceID string `json:"device_id"`
	}
	a.must("device.revoke", map[string]any{"device": "router"}, &revoked)
	if revoked.DeviceID != router.DeviceID {
		t.Fatalf("device.revoke: %+v", revoked)
	}
	a.must("device.list", nil, &devs)
	if len(devs.Devices) != 1 {
		t.Fatalf("devices after revoke: %+v", devs)
	}
	var admins struct {
		Admins []struct {
			ID   string `json:"id"`
			Root bool   `json:"root"`
			Self bool   `json:"self"`
		} `json:"admins"`
	}
	a.must("admin.list", nil, &admins)
	if len(admins.Admins) != 1 || admins.Admins[0].ID != ci.ID || !admins.Admins[0].Root || !admins.Admins[0].Self {
		t.Fatalf("admin.list: %+v", admins)
	}
	a.fails("admin.revoke", map[string]any{"key": ci.ID}, "root_key_irrevocable")
	a.must("client.revoke", map[string]any{"client": "alice"}, nil)
	a.fails("client.resume", map[string]any{"client": "alice"}, "client_revoked")
	node.Tick()
	ps = profileState{}
	b.must("profile.refresh", nil, &ps)
	if ps.Status.State != "revoked" {
		t.Fatalf("profile after revocation: %+v", ps)
	}

	// The VPN config for the Apple extension carries the device
	// credential from the signed record.
	var cfg struct {
		Profile json.RawMessage `json:"profile"`
	}
	b.must("vpn.config", nil, &cfg)
	if !bytes.Contains(cfg.Profile, []byte(`"vless"`)) {
		t.Fatalf("vpn.config: %s", cfg.Profile)
	}

	// State survives a reopen with the same key; another key is refused.
	a.Close()
	a2 := openCore(t, dirA, keyA, node, agents)
	var ci2 clusterInfo
	a2.must("cluster.state", nil, &ci2)
	if ci2.ID != ci.ID || ci2.Servers != 1 || ci2.Clients != 1 || ci2.Devices != 1 {
		t.Fatalf("after reopen: %+v (before %+v)", ci2, ci)
	}
	a2.must("client.list", nil, &clients)
	if len(clients.Clients) != 1 || clients.Clients[0].Name != "alice" {
		t.Fatalf("client.list after reopen: %+v", clients)
	}
	a2.Close()
	cfgJSON, _ := json.Marshal(config{BaseDir: dirA})
	_, err := Open(string(cfgJSON), newKey(), nil)
	var oe struct{ Code, Message string }
	if err == nil || json.Unmarshal([]byte(err.Error()), &oe) != nil || oe.Code != "wrong_storage_key" {
		t.Fatalf("open with another key: %v", err)
	}
	// The private keys are sealed on disk.
	for _, f := range []string{"admin.key", "cluster_ssh"} {
		raw, err := os.ReadFile(filepath.Join(a.admin().Home.Dir, f))
		if err != nil || !bytes.HasPrefix(raw, []byte("KVNSEAL1")) {
			t.Fatalf("%s is not sealed: %v", f, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(accessDir(t, b), "device.key"))
	if err != nil || !bytes.HasPrefix(raw, []byte("KVNSEAL1")) {
		t.Fatalf("device key is not sealed: %v", err)
	}
	t.Logf("%d events on the admin core, %d on the client core; tunnels %v", len(a.rec.all()), len(b.rec.all()), node.Tunnels())
}

// A long operation does not block other calls and can be cancelled; a
// second add of the same target is refused while it runs.
func TestLongOperationCancel(t *testing.T) {
	node := fakenode.New(t)
	node.Block = true
	a := openCore(t, t.TempDir(), newKey(), node, agentDir(t))
	a.must("cluster.create", map[string]any{"name": "x"}, nil)
	var started struct {
		ID string `json:"operation_id"`
	}
	a.must("server.add", map[string]any{"host": "slow.example", "password": "pw"}, &started)
	select {
	case <-node.Started:
	case <-time.After(10 * time.Second):
		t.Fatal("provisioning did not start")
	}
	// Other calls run meanwhile, concurrently.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			if i%2 == 0 {
				a.must("client.add", map[string]any{"name": fmt.Sprintf("c%d", i)}, nil)
			} else {
				a.must("client.list", nil, nil)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("call took %s while an operation runs", d)
			}
		}()
	}
	wg.Wait()
	var ci clusterInfo
	a.must("cluster.state", nil, &ci)
	if ci.Clients != 4 {
		t.Fatalf("clients = %d", ci.Clients)
	}
	a.fails("server.add", map[string]any{"host": "slow.example", "port": 22}, "busy")
	var list struct {
		Operations []struct {
			ID     string `json:"operation_id"`
			Method string `json:"method"`
			State  string `json:"state"`
		} `json:"operations"`
	}
	a.must("operation.list", nil, &list)
	if len(list.Operations) != 1 || list.Operations[0].ID != started.ID || list.Operations[0].State != "running" || list.Operations[0].Method != "server.add" {
		t.Fatalf("operation.list: %+v", list)
	}
	a.must("operation.cancel", map[string]any{"operation_id": started.ID}, nil)
	end := a.rec.wait(10*time.Second, opEvent("operation.failed", started.ID))
	if o := decodeEnd(t, end); o.Error == nil || o.Error.Code != "cancelled" {
		t.Fatalf("cancelled operation: %s", end.Raw)
	}
	a.fails("operation.cancel", map[string]any{"operation_id": started.ID}, "not_found")
	a.fails("operation.cancel", map[string]any{"operation_id": "nope"}, "not_found")
	var op struct{ State string }
	a.must("operation.get", map[string]any{"operation_id": started.ID}, &op)
	if op.State != "failed" {
		t.Fatalf("operation.get: %+v", op)
	}
	// Ordered: started, the first step running, its failure, failed.
	var kinds []string
	for _, e := range opEvents(a.rec.all(), started.ID) {
		var p struct {
			Step *struct{ Step, Status string } `json:"step"`
		}
		json.Unmarshal(e.Data, &p)
		if p.Step != nil {
			kinds = append(kinds, p.Step.Step+":"+p.Step.Status)
		} else if e.Type != "operation.progress" {
			kinds = append(kinds, e.Type)
		}
	}
	if strings.Join(kinds, ",") != "operation.started,connect:running,connect:failed,operation.failed" {
		t.Fatalf("events: %v", kinds)
	}
	// The target is free again; the server list is unchanged.
	var servers struct {
		Servers []any `json:"servers"`
	}
	a.must("server.list", nil, &servers)
	if len(servers.Servers) != 0 {
		t.Fatalf("servers after a cancelled add: %+v", servers)
	}
	a.fails("operation.get", map[string]any{"operation_id": "bad id!"}, "not_found")
	a.fails("server.add", map[string]any{"host": "slow.example", "operation_id": "bad id!"}, "bad_request")
}

func TestErrorCodes(t *testing.T) {
	a := openCore(t, t.TempDir(), newKey(), nil, "")
	a.fails("no.such", nil, "unknown_method")
	msg := a.fails("cluster.create", `{"name": "x", "password": "hunter2\q"}`, "bad_request")
	if strings.Contains(msg, "hunter2") || strings.Contains(msg, `\q`) {
		t.Fatalf("decode error echoes input: %s", msg)
	}
	a.fails("cluster.create", `{"name": 5}`, "bad_request")
	a.fails("cluster.create", `{"name": "x"} {}`, "bad_request")
	a.fails("cluster.create", `{"name": "x", "extra": 1}`, "bad_request")
	a.fails("device.add", map[string]any{"client": "x"}, "not_initialized")
	a.fails("profile.refresh", nil, "not_enrolled")
	a.fails("vpn.config", nil, "not_enrolled")
	a.fails("vpn.start", map[string]any{"socks_listen": "127.0.0.1:0"}, "not_enrolled")
	a.fails("vpn.start", map[string]any{"mode": "warp", "profile": map[string]any{}}, "bad_request")
	a.fails("vpn.start", map[string]any{"socks_listen": "127.0.0.1:0", "profile": map[string]any{"version": 1}}, "bad_request")
	var st struct{ State string }
	a.must("vpn.stop", nil, &st)
	if st.State != "stopped" {
		t.Fatalf("vpn.stop: %+v", st)
	}
	a.must("cluster.create", map[string]any{"name": "x"}, nil)
	a.fails("client.pause", map[string]any{"client": "nobody"}, "not_found")
	a.fails("client.pause", map[string]any{}, "bad_request")
	a.must("client.add", map[string]any{"name": "twin"}, nil)
	a.must("client.add", map[string]any{"name": "twin"}, nil)
	a.fails("device.add", map[string]any{"client": "twin"}, "ambiguous")
	a.must("client.add", map[string]any{"name": "solo"}, nil)
	a.fails("device.add", map[string]any{"client": "solo", "invite": true}, "no_servers")
	a.fails("device.add", map[string]any{"client": "solo", "type": "toaster"}, "bad_request")
	a.fails("client.add", map[string]any{"name": "neg", "max_devices": -1}, "bad_request")
	a.fails("cluster.recover", map[string]any{}, "bad_request")
	a.fails("server.add", map[string]any{"password": "x"}, "bad_request")
	a.fails("server.add", map[string]any{"host": "h", "identity_pem": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"}, "bad_request")
	a.fails("server.remove", map[string]any{"name": "nope"}, "not_found")
	a.fails("usage.list", map[string]any{"period": "2026-13"}, "bad_request")
	a.fails("xray.prepare", map[string]any{"arch": []string{"mips"}}, "bad_request")
	// server.add without agent binaries: the operation fails with a code.
	node := fakenode.New(t)
	a.admin().Provision, a.admin().Connect = node.Provision, node.Connect
	_, end := a.runOp("server.add", map[string]any{"host": "h"}, 10*time.Second)
	if o := decodeEnd(t, end); o.Error == nil || o.Error.Code != "agent_binary_missing" {
		t.Fatalf("server.add without agents: %s", end.Raw)
	}
	var methods struct{ Methods []string }
	a.must("core.methods", nil, &methods)
	var v struct {
		Version, XrayCore, Surface string
		API                        int
	}
	a.must("core.version", nil, &v)
	if v.API != 1 || len(methods.Methods) < 30 {
		t.Fatalf("core.version %+v, %d methods", v, len(methods.Methods))
	}
	a.Close()
	a.fails("cluster.state", nil, "closed")
	if _, err := Open(`{"base_dir": "relative"}`, newKey(), nil); err == nil || !strings.Contains(err.Error(), `"bad_request"`) {
		t.Fatalf("relative base_dir: %v", err)
	}
	if _, err := Open(fmt.Sprintf(`{"base_dir": %q}`, t.TempDir()), make([]byte, 16), nil); err == nil || !strings.Contains(err.Error(), `"bad_request"`) {
		t.Fatalf("short key: %v", err)
	}
}

// networkList is the result of cluster.list.
type networkList struct {
	Active   string `json:"active"`
	Networks []struct {
		ID              string    `json:"id"`
		Active          bool      `json:"active"`
		AddedAt         time.Time `json:"added_at"`
		State           string    `json:"state"`
		ClusterID       string    `json:"cluster_id"`
		Name            string    `json:"name"`
		Role            string    `json:"role"`
		Servers         int       `json:"servers"`
		Clients         int       `json:"clients"`
		SSH             bool      `json:"ssh"`
		SetupUnfinished bool      `json:"setup_unfinished"`
		Takeover        bool      `json:"takeover"`
		Join            *struct {
			ClusterID string `json:"cluster_id"`
			Request   string `json:"request"`
		} `json:"join"`
		Recovery *struct {
			OldClusterID string `json:"old_cluster_id"`
		} `json:"recovery"`
		OldClusterID string `json:"old_cluster_id"`
		Error        *struct {
			Code string `json:"code"`
		} `json:"error"`
	} `json:"networks"`
}
