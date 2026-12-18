// Command presets downloads the sources of the presets (docs/M5.md, 7)
// and writes the snapshots built into the app:
//
//	cd core && go run ./cmd/presets [-out routing/presets/data] [-full ../build/presets]
//
// (make presets). It runs on a developer's machine and connects directly;
// the app downloads the same sources only through the VPN tunnel. The
// snapshots are committed with the date of the download; -full also
// writes the presets without a snapshot (ru-blocked-full, ru-direct-ip;
// not built into the app) there as <id>.txt for the memory test
// (core/engine, TestPresetMemory).
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
	"kvn/core/routing/fetch"
	"kvn/core/routing/presets"
)

func main() {
	out := flag.String("out", "routing/presets/data", "directory of the snapshots")
	full := flag.String("full", "", "also write the presets without a snapshot into this directory (<id>.txt)")
	flag.Parse()
	// A developer's tool: the direct connection is explicit here.
	f := fetch.New((&net.Dialer{Timeout: 20 * time.Second}).DialContext)
	now := time.Now().UTC().Truncate(time.Second)
	for _, p := range presets.All() {
		path := ""
		switch {
		case p.SnapshotFile() != "":
			path = filepath.Join(*out, p.SnapshotFile())
		case *full != "":
			path = filepath.Join(*full, p.ID+".txt")
		default:
			continue
		}
		var parts []*routing.Content
		for _, s := range p.Sources {
			c, err := download(f, s)
			if err != nil {
				fail("%s: %v", p.ID, err)
			}
			fmt.Printf("%s: %s: %d domains, %d networks\n", p.ID, s.URLs[0], len(c.Domains), len(c.CIDRs))
			parts = append(parts, c)
		}
		m, st := presets.Assemble(p.Sources, parts)
		res := 0
		if p.Action == profile.ActionDirect {
			_, res = routing.WithoutResolvers(m.CIDRs)
		}
		fmt.Printf("%s: removed %d special-use names, %d special networks, %d outside the bounds; %d networks hold a public resolver (cut out when compiled)\n",
			p.ID, st.SpecialNames, st.SpecialNets, st.Outside, res)
		text := presets.SnapshotText(p, m, now)
		if _, err := presets.ParseSnapshot(text); err != nil {
			fail("%s: the snapshot does not read back: %v", p.ID, err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fail("%v", err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			fail("%v", err)
		}
		fmt.Printf("%s: %d domains, %d networks, %d bytes -> %s\n", p.ID, len(m.Domains), len(m.CIDRs), len(text), path)
	}
}

// download takes a source from its first URL that answers.
func download(f *fetch.Fetcher, s presets.Source) (*routing.Content, error) {
	var last error
	for _, u := range s.URLs {
		r, err := f.Get(context.Background(), fetch.Request{URL: u}, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "presets: %s: %v\n", u, err)
			last = err
			continue
		}
		return s.Parse(r.Body)
	}
	return nil, last
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "presets: "+format+"\n", a...)
	os.Exit(1)
}
