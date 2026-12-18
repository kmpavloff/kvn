// Package presets is the app's catalogue of ready-made lists for Russia
// (docs/M5.md, 7): what each preset is made of, where its sources are, how
// often the app updates it, and the snapshots of the small presets built
// into the app (data/, made by core/cmd/presets; licences in
// data/NOTICE.txt).
//
// A network's routing record and the device's settings refer to a preset
// by its ID only, so the sources (and later the project's own mirror) are
// this version of the app's business: they live here, keyed by the ID.
package presets

import (
	"bufio"
	"embed"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"kvn/core/profile"
	"kvn/core/routing"
)

// IDs of the presets (stable: network records refer to them).
const (
	RuDirect      = "ru-direct"
	RuDirectIP    = "ru-direct-ip"
	RuBlocked     = "ru-blocked"
	RuBlockedFull = "ru-blocked-full"
)

// Source is one file a preset is made of.
type Source struct {
	// URLs: the source and its mirrors, tried in order.
	URLs []string
	// Format: a routing.Format* format.
	Format string
	// Within: the file's networks only bound the preset's other networks
	// (a network outside them is left out); its own entries are not
	// taken.
	Within bool
}

// Preset is a ready-made list of the catalogue.
type Preset struct {
	ID string
	// Action is what the list does: through the VPN or direct (fixed).
	Action  string
	Sources []Source
	// Every is how often the app updates it from its sources (through the
	// tunnel, while the VPN is on or the app is open).
	Every time.Duration
	// Heavy: large (tens of MB of the engine's memory); not on by default,
	// downloaded when enabled.
	Heavy bool
	// snapshot is its file in data/ ("" for none: downloaded when enabled).
	snapshot string
}

const day = 24 * time.Hour

// GitHub files come from raw.githubusercontent.com, with jsDelivr as the
// mirror (it serves files under 20 MB; both send gzip).
func github(repo, ref, path string) []string {
	return []string{"https://raw.githubusercontent.com/" + repo + "/" + ref + "/" + path,
		"https://cdn.jsdelivr.net/gh/" + repo + "@" + ref + "/" + path}
}

// amnezia are the files of lib4u/amnezia-tunneling-ru (rebuilt daily by
// its GitHub Action): from raw.githubusercontent.com, which sends them
// with gzip (98 KB for the three files instead of 1.1 MB), with the
// release "latest" as the mirror (the same build, no gzip).
func amnezia(file string) []string {
	return []string{"https://raw.githubusercontent.com/lib4u/amnezia-tunneling-ru/main/" + file,
		"https://github.com/lib4u/amnezia-tunneling-ru/releases/download/latest/" + file}
}

// catalogue is in the order the lists are applied (docs/M5.md, 17.6):
// the lists of blocked sites first, so that a blocked site in .ru (or on
// a Russian network) goes through the VPN although the ru-direct presets
// send .ru and Russian networks direct; the networks of all of Russia
// last.
var catalogue = []*Preset{
	{ID: RuBlocked, Action: profile.ActionProxy, Every: day, snapshot: "ru-blocked.txt", Sources: []Source{
		{URLs: []string{"https://community.antifilter.download/list/domains.lst"}, Format: routing.FormatDomains},
		{URLs: []string{"https://community.antifilter.download/list/community.lst"}, Format: routing.FormatCIDRs},
		{URLs: github("1andrevich/Re-filter-lists", "main", "community.lst"), Format: routing.FormatDomains},
	}},
	{ID: RuBlockedFull, Action: profile.ActionProxy, Every: day, Heavy: true, Sources: []Source{
		{URLs: github("1andrevich/Re-filter-lists", "main", "domains_all.lst"), Format: routing.FormatDomains},
		{URLs: []string{"https://antifilter.download/list/allyouneed.lst"}, Format: routing.FormatCIDRs},
	}},
	// Domains of Russian sites and services (28 v2fly categories), and
	// the networks where they live — only those inside Russia's address
	// space (amnezia-ip.json): the file also has single addresses of
	// foreign CDNs (Cloudflare, AWS, Fastly) that many other sites share.
	{ID: RuDirect, Action: profile.ActionDirect, Every: day, snapshot: "ru-direct.txt", Sources: []Source{
		{URLs: amnezia("amnezia.json"), Format: routing.FormatAmnezia},
		{URLs: amnezia("amnezia-ip-lite.json"), Format: routing.FormatAmnezia},
		{URLs: amnezia("amnezia-ip.json"), Format: routing.FormatAmnezia, Within: true},
	}},
	// All of Russia's IPv4 networks (v2fly/geoip ru.txt): for apps that
	// connect by address, without a name.
	{ID: RuDirectIP, Action: profile.ActionDirect, Every: day, Sources: []Source{
		{URLs: amnezia("amnezia-ip.json"), Format: routing.FormatAmnezia},
	}},
}

// All returns the catalogue, in the order the lists are applied.
func All() []*Preset { return catalogue }

// Get returns the preset with that ID, or nil.
func Get(id string) *Preset {
	for _, p := range catalogue {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// Rank is the place of a preset in the catalogue (len(All()) for an ID
// that is not in it).
func Rank(id string) int {
	for i, p := range catalogue {
		if p.ID == id {
			return i
		}
	}
	return len(catalogue)
}

// SnapshotFile is the name of its snapshot in data/ ("": none).
func (p *Preset) SnapshotFile() string { return p.snapshot }

// Hosts are the hosts of the preset's first URLs (what diagnostics may
// name).
func (p *Preset) Hosts() []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range p.Sources {
		h := s.URLs[0]
		h = strings.TrimPrefix(h, "https://")
		if i := strings.IndexByte(h, '/'); i >= 0 {
			h = h[:i]
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

//go:embed data/*.txt
var data embed.FS

// Notice is the attribution and the licences of the sources
// (data/NOTICE.txt): the app shows it next to the presets.
var Notice = func() string { b, _ := data.ReadFile("data/NOTICE.txt"); return string(b) }()

// Snapshot is a preset's content as built into the app.
type Snapshot struct {
	// Date is when the sources were downloaded.
	Date    time.Time
	Content routing.Content
}

var snapshots sync.Map // preset ID → *Snapshot

// Snapshot returns the preset's snapshot built into the app (nil for a
// preset without one).
func (p *Preset) Snapshot() *Snapshot {
	if p.snapshot == "" {
		return nil
	}
	if s, ok := snapshots.Load(p.ID); ok {
		return s.(*Snapshot)
	}
	b, err := data.ReadFile("data/" + p.snapshot)
	if err != nil {
		return nil
	}
	s, err := ParseSnapshot(string(b))
	if err != nil {
		return nil
	}
	snapshots.Store(p.ID, s)
	return s
}

// snapshotDate is the header line with the date of a snapshot.
const snapshotDate = "# snapshot: "

// ParseSnapshot reads a snapshot file (SnapshotText).
func ParseSnapshot(text string) (*Snapshot, error) {
	var date time.Time
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), snapshotDate); ok {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("presets: snapshot date: %w", err)
			}
			date = t
			break
		}
	}
	if date.IsZero() {
		return nil, errors.New("presets: snapshot without a date")
	}
	p, err := routing.Parse(text, routing.FormatDomains)
	if err != nil {
		return nil, err
	}
	return &Snapshot{Date: date, Content: routing.Content{Domains: p.Domains, CIDRs: p.CIDRs}}, nil
}

// SnapshotText renders a preset's content as a snapshot file: a header
// (the preset, the date, the sources) and one entry per line.
func SnapshotText(p *Preset, c *routing.Content, date time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# kvn preset %s (made by core/cmd/presets; do not edit)\n", p.ID)
	fmt.Fprintf(&b, "%s%s\n", snapshotDate, date.UTC().Format(time.RFC3339))
	for _, s := range p.Sources {
		fmt.Fprintf(&b, "# source: %s", s.URLs[0])
		if s.Within {
			b.WriteString(" (bounds the networks only)")
		}
		b.WriteString("\n")
	}
	b.WriteString("# licences: NOTICE.txt\n")
	for _, d := range c.Domains {
		b.WriteString(d + "\n")
	}
	for _, d := range c.CIDRs {
		b.WriteString(d + "\n")
	}
	return b.String()
}

// Parse reads one source's file into entries.
func (s Source) Parse(body []byte) (*routing.Content, error) {
	p, err := routing.Parse(string(body), s.Format)
	if err != nil {
		return nil, err
	}
	return &routing.Content{Domains: p.Domains, CIDRs: p.CIDRs}, nil
}

// Assemble makes a preset's (or a list by URL's) content from its sources'
// parts, in the order of srcs: the networks of Within sources bound the
// others'; what no list may decide is removed (routing.CleanDownloaded);
// then Merge. The stats say what the cleaning removed.
func Assemble(srcs []Source, parts []*routing.Content) (*routing.Content, routing.CleanStats) {
	var within []netip.Prefix
	for i, s := range srcs {
		if !s.Within {
			continue
		}
		if within == nil {
			within = []netip.Prefix{}
		}
		for _, c := range parts[i].CIDRs {
			if p, err := profile.ParseCIDR(c); err == nil {
				within = append(within, p)
			}
		}
	}
	var total routing.CleanStats
	var cleaned []*routing.Content
	for i, s := range srcs {
		if s.Within {
			continue
		}
		c, st := routing.CleanDownloaded(parts[i], within)
		total.SpecialNames += st.SpecialNames
		total.SpecialNets += st.SpecialNets
		total.Outside += st.Outside
		cleaned = append(cleaned, c)
	}
	return Merge(cleaned...), total
}

// Merge joins the sources of a preset into one list: without duplicates,
// and without domain entries that a "domain:" entry of the list already
// covers (domain:sber.ru next to domain:ru): the same matches with fewer
// entries, so less of the engine's memory. Domains and networks are
// sorted.
func Merge(parts ...*routing.Content) *routing.Content {
	suffixes := map[string]bool{}
	seen := map[string]bool{}
	var domains, cidrs []string
	for _, p := range parts {
		for _, d := range p.Domains {
			if !seen[d] {
				seen[d] = true
				domains = append(domains, d)
				if kind, v := profile.SplitDomainEntry(d); kind == profile.KindDomain {
					suffixes[v] = true
				}
			}
		}
		for _, c := range p.CIDRs {
			if !seen[c] {
				seen[c] = true
				cidrs = append(cidrs, c)
			}
		}
	}
	out := &routing.Content{Domains: []string{}, CIDRs: cidrs}
	for _, d := range domains {
		kind, v := profile.SplitDomainEntry(d)
		if (kind == profile.KindDomain || kind == profile.KindFull) && covered(v, suffixes, kind == profile.KindFull) {
			continue
		}
		out.Domains = append(out.Domains, d)
	}
	sort.Strings(out.Domains)
	sort.Strings(out.CIDRs)
	if out.CIDRs == nil {
		out.CIDRs = []string{}
	}
	return out
}

// covered reports whether a domain: entry for name (full: with self)
// covers it: a parent domain, or for full: the name itself.
func covered(name string, suffixes map[string]bool, self bool) bool {
	if self && suffixes[name] {
		return true
	}
	for s := name; ; {
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if suffixes[s] {
			return true
		}
	}
}
