package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kvn/internal/admin"
	"kvn/internal/model"
)

// "kvn routing" against two agents inside VLESS (the root module's build:
// plain ASCII entries): add lists, set the mode, show, remove, clear; bad
// input exits 2 without signing anything.
func TestRoutingCommands(t *testing.T) {
	home := t.TempDir()
	if _, e, code := kvn(t, home, "", "init", "--name", "fam"); code != 0 {
		t.Fatal(e)
	}
	tunnel := vlessNodes(t, home, "vps1", "vps2")
	cmd := func(args ...string) (string, string, int) {
		t.Helper()
		var out, errb bytes.Buffer
		code := Run(context.Background(), append([]string{"--home", home}, args...), strings.NewReader(""), &out, &errb, Options{Tunnel: tunnel})
		return out.String(), errb.String(), code
	}
	out, e, code := cmd("routing", "show")
	if code != 0 || !strings.Contains(out, "no routing rules") {
		t.Fatalf("show before: %d %s %s", code, out, e)
	}
	file := filepath.Join(t.TempDir(), "work.txt")
	os.WriteFile(file, []byte("# work\nexample.com\n198.51.100.0/24\n"), 0o600)
	for _, args := range [][]string{
		{"routing", "add", "Russian sites", "--preset", "ru-direct", "--action", "direct"},
		{"routing", "add", "Work", "--action", "proxy", "--file", file},
		{"routing", "add", "Mine", "--action", "direct", "--entry", "Bank.example.ru", "--entry", "203.0.113.7"},
		{"routing", "add", "Blocked", "--action", "proxy", "--url", "https://lists.example.org/b.lst", "--format", "domains"},
		{"routing", "mode", "except"},
	} {
		if _, e, code := cmd(args...); code != 0 || !strings.Contains(e, "delivered to 2 of 2 servers") {
			t.Fatalf("%v: %d %s", args, code, e)
		}
	}
	out, _, _ = cmd("routing", "show")
	for _, want := range []string{"mode for devices that follow the network: except", "Russian sites [ru-direct]: direct, preset ru-direct",
		"Work [list-1]: through the VPN, 1 sites, 1 networks", "    example.com", "    bank.example.ru", "    203.0.113.7",
		"Blocked [url-1]: through the VPN, list by URL from lists.example.org (domains)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show lacks %q:\n%s", want, out)
		}
	}
	rep, _ := (&admin.Home{Dir: home}).Replica()
	v, _ := model.NewView(rep)
	if v.Routing == nil || len(v.Routing.Lists) != 4 || v.Routing.Lists[2].Domains[0] != "domain:bank.example.ru" {
		t.Fatalf("record: %+v", v.Routing)
	}
	before, _ := rep.Get(model.KindRouting, rep.ClusterID())

	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"routing", "mode", "sometimes"}, 2, "routing mode all|except|only|none"},
		{[]string{"routing", "add", "Work", "--action", "proxy", "--entry", "a.example"}, 2, "already has a list"},
		{[]string{"routing", "add", "X", "--entry", "a.example"}, 2, "--action is required"},
		{[]string{"routing", "add", "X", "--action", "direct", "--entry", "0.0.0.0/0"}, 2, "too wide"},
		{[]string{"routing", "add", "X", "--action", "proxy", "--url", "http://lists.example.org/x"}, 1, "not https"},
		{[]string{"routing", "remove", "Nope"}, 1, `no list "Nope"`},
		{[]string{"routing", "frobnicate"}, 2, "routing show"},
	} {
		_, e, code := cmd(c.args...)
		if code != c.code || !strings.Contains(e, c.msg) {
			t.Errorf("%v: code %d, %q", c.args, code, e)
		}
	}
	rep, _ = (&admin.Home{Dir: home}).Replica()
	if after, _ := rep.Get(model.KindRouting, rep.ClusterID()); after.Version != before.Version {
		t.Fatal("a refused command signed the rules")
	}

	if _, e, code := cmd("routing", "remove", "Work"); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := cmd("routing", "mode", "none"); code != 0 {
		t.Fatal(e)
	}
	out, _, _ = cmd("routing", "show", "--json")
	if strings.Contains(out, "Work") || strings.Contains(out, `"mode"`) || !strings.Contains(out, "ru-direct") {
		t.Fatalf("after remove and mode none:\n%s", out)
	}
	if _, e, code := cmd("routing", "clear"); code != 0 || !strings.Contains(e, "delivered to 2 of 2") {
		t.Fatal(e)
	}
	if out, _, _ := cmd("routing", "show"); !strings.Contains(out, "no routing rules") {
		t.Fatalf("after clear:\n%s", out)
	}
}
