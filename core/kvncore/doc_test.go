package kvncore

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"kvn/core/kvntunnel"
	"kvn/internal/clientapi"
)

// TestCoreAPIDoc fails when a method, event type or error code of the
// core is not documented in docs/CORE-API.md, or the document lists a
// method that does not exist.
func TestCoreAPIDoc(t *testing.T) {
	doc, err := os.ReadFile("../../docs/CORE-API.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^### `([a-z_.]+)`").FindAllStringSubmatch(text, -1) {
		documented[m[1]] = true
	}

	c := openCore(t, t.TempDir(), newKey(), nil, "")
	methods := c.d.Methods()
	registered := map[string]bool{}
	for _, m := range methods {
		registered[m] = true
		if !documented[m] {
			t.Errorf("method %s is not documented", m)
		}
	}
	for m := range documented {
		if !registered[m] {
			t.Errorf("documented method %s does not exist", m)
		}
	}
	// The tunnel surface is a subset.
	tn := kvntunnel.NewTunnel(nil)
	defer tn.Close()
	for _, m := range regexp.MustCompile(`"([a-z]+\.[a-z_]+)"`).FindAllStringSubmatch(tn.Call("core.methods", ""), -1) {
		if !registered[m[1]] {
			t.Errorf("tunnel method %s is not a core method", m[1])
		}
	}

	// Event types and error codes, from the sources.
	sources := []string{"../internal/callapi", "../internal/vpnhost", ".", "../../internal/adminops"}
	events, codes := map[string]bool{}, map[string]bool{}
	for _, c := range []string{clientapi.CodeInviteInvalid, clientapi.CodeInviteExpired, clientapi.CodeInviteUsed, clientapi.CodeRateLimited} {
		codes[c] = true
	}
	emitRE := regexp.MustCompile(`(?:Emit|emit)\("([a-z]+\.[a-z_]+)"`)
	codeRE := regexp.MustCompile(`\bCode[A-Za-z]+\s*=\s*"([a-z_]+)"`)
	for _, dir := range sources {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range emitRE.FindAllStringSubmatch(string(b), -1) {
				events[m[1]] = true
			}
			for _, m := range codeRE.FindAllStringSubmatch(string(b), -1) {
				codes[m[1]] = true
			}
		}
	}
	if len(events) < 8 || len(codes) < 40 {
		t.Fatalf("found only %d event types and %d codes in the sources", len(events), len(codes))
	}
	for _, kind := range []struct {
		name string
		set  map[string]bool
	}{{"event type", events}, {"error code", codes}} {
		var missing []string
		for v := range kind.set {
			if !strings.Contains(text, "`"+v+"`") {
				missing = append(missing, v)
			}
		}
		sort.Strings(missing)
		for _, v := range missing {
			t.Errorf("%s %s is not documented", kind.name, v)
		}
	}
	t.Logf("%d methods, %d event types, %d error codes documented", len(methods), len(events), len(codes))
}
