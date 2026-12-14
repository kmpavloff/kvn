package xray

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kvn/internal/vless"
)

func testConfig(t *testing.T, apiAddr string, port int) ServerConfig {
	t.Helper()
	priv, _, err := vless.GenerateRealityKey()
	if err != nil {
		t.Fatal(err)
	}
	return ServerConfig{
		APIAddr: apiAddr,
		Inbound: &Inbound{
			Port: port, SNI: "www.example.com", Dest: "www.example.com:443",
			PrivateKey: priv, ShortIDs: []string{"0123456789abcdef"},
			Users: []User{
				{Email: "d-b", UUID: "22222222-2222-4222-8222-222222222222"},
				{Email: "d-a", UUID: "11111111-1111-4111-8111-111111111111"},
			},
		},
	}
}

func TestRender(t *testing.T) {
	cfg := testConfig(t, "127.0.0.1:10085", 443)
	b, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`"access": "none"`, `"listen": "127.0.0.1:10085"`, `"statsUserUplink": true`,
		`"security": "reality"`, `"flow": "xtls-rprx-vision"`, `"127.0.0.0/8"`, `"decryption": "none"`,
		`"sockopt": {`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %s", want)
		}
	}
	if strings.Index(s, `"d-a"`) > strings.Index(s, `"d-b"`) {
		t.Error("users are not sorted")
	}
	// Deterministic.
	b2, _ := Render(cfg)
	if string(b) != string(b2) {
		t.Error("render is not deterministic")
	}
	// The static part ignores users but not the port.
	s1, _ := StaticPart(cfg)
	cfg2 := cfg
	in := *cfg.Inbound
	in.Users = nil
	cfg2.Inbound = &in
	s2, _ := StaticPart(cfg2)
	if string(s1) != string(s2) {
		t.Error("static part depends on users")
	}
	in.Port = 8443
	s3, _ := StaticPart(cfg2)
	if string(s1) == string(s3) {
		t.Error("static part ignores the port")
	}
	// No inbound: API only.
	b, _ = Render(ServerConfig{APIAddr: "127.0.0.1:10085"})
	if strings.Contains(string(b), InboundTag) {
		t.Error("inbound rendered without settings")
	}
}

func TestParseStats(t *testing.T) {
	out := []byte(`{"stat":[{"name":"user>>>d-1>>>traffic>>>uplink","value":12},
		{"name":"user>>>d-1>>>traffic>>>downlink","value":"34"},
		{"name":"inbound>>>vless-in>>>traffic>>>uplink","value":99},
		{"name":"user>>>d-2>>>traffic>>>downlink"}]}`)
	m, err := parseStats(out)
	if err != nil {
		t.Fatal(err)
	}
	if m["d-1"] != (Traffic{12, 34}) || m["d-2"] != (Traffic{}) || len(m) != 2 {
		t.Fatalf("got %+v", m)
	}
}

// xrayBin returns the xray binary for tests that need a real one, or skips.
func xrayBin(t *testing.T) string {
	bin := os.Getenv("KVN_XRAY_BIN")
	if bin == "" {
		t.Skip("set KVN_XRAY_BIN to an xray binary to run this test")
	}
	return bin
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestRealXray validates the rendered config with xray itself and drives
// the live API (add, list, remove users; stats; uptime).
func TestRealXray(t *testing.T) {
	bin := xrayBin(t)
	dir := t.TempDir()
	apiAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	cfg := testConfig(t, apiAddr, freePort(t))
	b, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "run", "-test", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("xray rejects the config: %v\n%s", err, out)
	} else if strings.Contains(strings.ToLower(string(out)), "deprecated") {
		t.Fatalf("xray warns about a deprecated setting:\n%s", out)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	api := &CLI{Bin: bin, Server: apiAddr, TmpDir: dir, Timeout: 3 * time.Second}
	ctx := context.Background()
	var users []User
	for i := 0; ; i++ {
		if users, err = api.Users(ctx); err == nil {
			break
		}
		if i > 50 {
			t.Fatalf("xray API never came up: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(users) != 2 {
		t.Fatalf("users = %+v", users)
	}
	if err := api.AddUsers(ctx, cfg.Inbound.Port, []User{{Email: "d-c", UUID: "33333333-3333-4333-8333-333333333333"}}); err != nil {
		t.Fatal(err)
	}
	// Adding an existing user is reported as an error (the CLI exits 0).
	if err := api.AddUsers(ctx, cfg.Inbound.Port, []User{{Email: "d-c", UUID: "33333333-3333-4333-8333-333333333333"}}); err == nil {
		t.Fatal("duplicate add not detected")
	}
	if err := api.RemoveUsers(ctx, []string{"d-a"}); err != nil {
		t.Fatal(err)
	}
	if err := api.RemoveUsers(ctx, []string{"d-a"}); err == nil {
		t.Fatal("removing a missing user not detected")
	}
	users, err = api.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range users {
		got[u.Email] = u.UUID
	}
	if len(got) != 2 || got["d-b"] == "" || got["d-c"] != "33333333-3333-4333-8333-333333333333" {
		t.Fatalf("users after update = %v", got)
	}
	if _, err := api.UserStats(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := api.Uptime(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := Version(ctx, bin); err != nil || v == "" {
		t.Fatalf("version: %q %v", v, err)
	}
	// With xray gone, calls fail instead of returning empty data.
	cmd.Process.Kill()
	cmd.Wait()
	if _, err := api.Users(ctx); err == nil {
		t.Fatal("Users succeeded with xray stopped")
	}
	if _, err := api.Uptime(ctx); err == nil {
		t.Fatal("Uptime succeeded with xray stopped")
	}
}

// The client API rules come first and in order (see clientAPIRules); the
// outbounds go to the fixed listeners only.
func TestRenderClientAPI(t *testing.T) {
	cfg := testConfig(t, "127.0.0.1:10085", 443)
	cfg.ClientAPIAddr, cfg.EnrollAPIAddr = "127.0.0.1:7071", "127.0.0.1:7072"
	b, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Outbounds []struct {
			Tag      string
			Settings struct {
				Redirect   string
				FinalRules []struct {
					Action string
					IP     []string
					Port   string
				}
			}
		}
		Routing struct {
			Rules []struct {
				User        []string
				Domain      []string
				IP          []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	r := m.Routing.Rules
	if len(r) != 5 ||
		r[0].OutboundTag != TagEnrollAPI || r[0].User[0] != "kvn.enroll" || r[0].Domain[0] != "full:api.kvn.invalid" ||
		r[1].OutboundTag != "block" || r[1].User[0] != "kvn.enroll" || len(r[1].Domain) != 0 || len(r[1].IP) != 0 ||
		r[2].OutboundTag != TagClientAPI || len(r[2].User) != 0 ||
		r[4].OutboundTag != "block" || len(r[4].IP) == 0 {
		t.Fatalf("rules: %+v", r)
	}
	if m.Outbounds[0].Tag != "direct" {
		t.Fatal("direct must stay the default outbound")
	}
	got := map[string]string{}
	for _, o := range m.Outbounds {
		if o.Settings.Redirect != "" {
			fr := o.Settings.FinalRules
			if len(fr) != 1 || fr[0].Action != "allow" || fr[0].IP[0] != "127.0.0.1/32" {
				t.Fatalf("%s final rules: %+v", o.Tag, fr)
			}
			got[o.Tag] = o.Settings.Redirect + "/" + fr[0].Port
		}
	}
	if got[TagClientAPI] != "127.0.0.1:7071/7071" || got[TagEnrollAPI] != "127.0.0.1:7072/7072" {
		t.Fatalf("client API outbounds: %v", got)
	}
}
