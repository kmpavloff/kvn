package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"kvn/internal/adminops"
	"kvn/internal/model"
)

// "kvn routing": the network's split tunnelling rules (docs/M5.md, 4 and
// 12.2), one routing record per network, signed and delivered like any
// change. How entries, files and presets are read is Options.Routing's:
// the full CLI (core/cmd/kvn) reads them with the app's syntax and preset
// catalogue; without it (this module's build, for its tests) entries
// must be plain ASCII names, addresses and networks, a file one per line,
// and a preset needs --action.

// RoutingListReq is a list of the network's rules as the admin gives it:
// a name, an action and one source (a preset, a URL and its format,
// entries as typed, or an imported file's text and its format); only an
// ID keeps that list as it is.
type RoutingListReq struct {
	ID      string
	Name    string
	Action  string
	Preset  string
	URL     string
	Format  string
	Entries []string
	Text    string
}

// RoutingSyntax reads the network's lists as the admin writes them.
type RoutingSyntax interface {
	// Lists makes the record's lists of reqs; cur are the lists now (a
	// request with only an ID keeps one of them). Errors may be
	// *adminops.Error.
	Lists(reqs []RoutingListReq, cur []model.RoutingList) ([]model.RoutingList, error)
	// Display writes a list's entries as a person reads them.
	Display(domains, cidrs []string) []string
}

func cmdRouting(ctx context.Context, e *env, sub string, args []string) error {
	switch sub {
	case "show":
		return cmdRoutingShow(ctx, e, args)
	case "mode", "set-mode":
		return cmdRoutingMode(ctx, e, args)
	case "add":
		return cmdRoutingAdd(ctx, e, args)
	case "remove":
		return cmdRoutingRemove(ctx, e, args)
	case "clear":
		return cmdRoutingClear(ctx, e, args)
	}
	return usageError("routing show | mode all|except|only|none | add NAME ... | remove NAME | clear")
}

func cmdRoutingShow(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "routing show")
	asJSON := fs.Bool("json", false, "print the record's content as JSON")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := e.ops.RoutingGet(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{"routing": st.Routing, "unreadable": st.Unreadable, "servers": st.Servers}, "", "  ")
		fmt.Fprintln(e.out, string(b))
		return nil
	}
	printRouting(e, st)
	return nil
}

func printRouting(e *env, st *adminops.RoutingState) {
	switch {
	case st.Unreadable:
		fmt.Fprintln(e.out, "the network has routing rules this version cannot read (a newer admin's); setting them replaces them")
	case st.Routing == nil:
		fmt.Fprintln(e.out, "the network has no routing rules: every device decides for itself")
	default:
		r := st.Routing
		mode := r.Mode
		if mode == "" {
			mode = "none (devices that follow the network send everything through the VPN)"
		}
		fmt.Fprintf(e.out, "mode for devices that follow the network: %s\n", mode)
		fmt.Fprintf(e.out, "updated %s by admin key %s\n", st.UpdatedAt.Local().Format("2006-01-02 15:04"), st.Author)
		if len(r.Lists) == 0 {
			fmt.Fprintln(e.out, "no lists")
		}
		for _, l := range r.Lists {
			name := l.Name
			if name == "" {
				name = l.ID
			}
			var what string
			switch l.Source() {
			case model.RoutingSourcePreset:
				what = "preset " + l.Preset
			case model.RoutingSourceURL:
				what = "list by URL from " + hostOf(l.URL)
				if l.Format != "" {
					what += " (" + l.Format + ")"
				}
			default:
				what = fmt.Sprintf("%d sites, %d networks", len(l.Domains), len(l.CIDRs))
			}
			fmt.Fprintf(e.out, "  %s [%s]: %s, %s\n", name, l.ID, actionText(l.Action), what)
			if l.Source() == model.RoutingSourceInline {
				for _, x := range e.routing.Display(l.Domains, l.CIDRs) {
					fmt.Fprintf(e.out, "    %s\n", x)
				}
			}
		}
		fmt.Fprintln(e.out, "people can choose another mode on their device; \"everything through the VPN\" turns the network's lists off")
	}
	var old, unknown []string
	for _, s := range st.Servers {
		switch {
		case s.Routing == nil:
			unknown = append(unknown, s.Name)
		case !*s.Routing:
			old = append(old, s.Name)
		}
	}
	if len(old) > 0 {
		fmt.Fprintf(e.out, "devices do not get the network's rules through: %s (upgrade them: \"kvn server upgrade\")\n", strings.Join(old, ", "))
	}
	if len(unknown) > 0 {
		fmt.Fprintf(e.out, "not known whether these servers hand the rules out (not reached): %s\n", strings.Join(unknown, ", "))
	}
}

func actionText(a string) string {
	switch a {
	case model.RoutingDirect:
		return "direct"
	case model.RoutingProxy:
		return "through the VPN"
	}
	return a
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
		return p.Hostname()
	}
	return "?"
}

// routingChange runs a change of the rules and prints the result.
func routingChange(ctx context.Context, e *env, change func(cur *model.Routing) (*model.Routing, error)) error {
	st, err := e.ops.RoutingSet(ctx, change)
	if err != nil {
		return err
	}
	printRouting(e, st)
	return nil
}

func cmdRoutingMode(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "routing mode")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("routing mode all|except|only|none")
	}
	mode := pos[0]
	switch mode {
	case "none":
		mode = ""
	case model.RoutingModeAll, model.RoutingModeExcept, model.RoutingModeOnly:
	default:
		return usageError("routing mode all|except|only|none")
	}
	return routingChange(ctx, e, func(cur *model.Routing) (*model.Routing, error) {
		next := &model.Routing{Mode: mode}
		if cur != nil {
			next.Lists = cur.Lists
		}
		return next, nil
	})
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdRoutingAdd(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "routing add")
	action := fs.String("action", "", "direct or proxy (through the VPN); a preset's own by default")
	preset := fs.String("preset", "", "a preset of the app's catalogue (ru-direct, ru-direct-ip, ru-blocked, ru-blocked-full)")
	link := fs.String("url", "", "an https URL the devices download the list from (through the VPN)")
	file := fs.String("file", "", "a file whose entries go into the record (up to 2000 entries in all)")
	format := fs.String("format", "", "the format of --url or --file: auto, domains, cidrs, amnezia, v2fly")
	var entries multiFlag
	fs.Var(&entries, "entry", "a site, address or network (repeat for more)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	usage := usageError("routing add NAME --action direct|proxy (--preset ID | --url URL [--format F] | --file F [--format F] | --entry E ...)")
	if len(pos) != 1 {
		return usage
	}
	req := RoutingListReq{Name: pos[0], Action: *action, Preset: *preset, URL: *link, Format: *format, Entries: entries}
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		req.Text = string(b)
	}
	return routingChange(ctx, e, func(cur *model.Routing) (*model.Routing, error) {
		next := &model.Routing{}
		var reqs []RoutingListReq
		if cur != nil {
			next.Mode = cur.Mode
			for _, l := range cur.Lists {
				if l.Name == req.Name || l.ID == req.Name {
					return nil, &adminops.Error{Code: adminops.CodeBadRequest, Err: fmt.Errorf("the network already has a list %q; remove it first", req.Name)}
				}
				reqs = append(reqs, RoutingListReq{ID: l.ID})
			}
		}
		ls, err := e.routing.Lists(append(reqs, req), listsOf(cur))
		if err != nil {
			return nil, err
		}
		next.Lists = ls
		return next, nil
	})
}

func listsOf(r *model.Routing) []model.RoutingList {
	if r == nil {
		return nil
	}
	return r.Lists
}

func cmdRoutingRemove(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "routing remove")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("routing remove NAME")
	}
	return routingChange(ctx, e, func(cur *model.Routing) (*model.Routing, error) {
		if cur != nil {
			for i, l := range cur.Lists {
				if l.Name == pos[0] || l.ID == pos[0] {
					next := &model.Routing{Mode: cur.Mode, Lists: append(append([]model.RoutingList{}, cur.Lists[:i]...), cur.Lists[i+1:]...)}
					return next, nil
				}
			}
		}
		return nil, &adminops.Error{Code: adminops.CodeNotFound, Err: fmt.Errorf("the network has no list %q", pos[0])}
	})
}

func cmdRoutingClear(ctx context.Context, e *env, args []string) error {
	fs := newFlags(e, "routing clear")
	if pos, err := parseFlags(fs, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageError("routing clear")
	}
	return routingChange(ctx, e, func(*model.Routing) (*model.Routing, error) { return nil, nil })
}

// basicRouting reads lists without the app's syntax (the root module's
// build): plain ASCII names (lower-cased; "*." and "." prefixes, "full:",
// "keyword:", "regexp:"), addresses and networks; a file one entry per
// line with "#" comments; any preset ID with an explicit action.
type basicRouting struct{}

func (basicRouting) Display(domains, cidrs []string) []string {
	out := make([]string, 0, len(domains)+len(cidrs))
	for _, d := range domains {
		if v, ok := strings.CutPrefix(d, "domain:"); ok {
			if _, err := model.ParseRoutingCIDR(v); err != nil {
				d = v
			}
		}
		out = append(out, d)
	}
	return append(out, cidrs...)
}

func (basicRouting) Lists(reqs []RoutingListReq, cur []model.RoutingList) ([]model.RoutingList, error) {
	bad := func(format string, a ...any) error {
		return &adminops.Error{Code: adminops.CodeBadRequest, Err: fmt.Errorf(format, a...)}
	}
	used := map[string]bool{}
	for _, r := range reqs {
		used[r.ID] = r.ID != ""
	}
	nextID := func(prefix string) string {
		for n := 1; ; n++ {
			if id := fmt.Sprintf("%s-%d", prefix, n); !used[id] {
				used[id] = true
				return id
			}
		}
	}
	var out []model.RoutingList
	for i, r := range reqs {
		if r.Preset == "" && r.URL == "" && len(r.Entries) == 0 && r.Text == "" && r.ID != "" {
			for _, c := range cur {
				if c.ID == r.ID {
					out = append(out, c)
				}
			}
			continue
		}
		l := model.RoutingList{ID: r.ID, Name: r.Name, Action: r.Action, Preset: r.Preset, URL: r.URL, Format: r.Format}
		lines := r.Entries
		if r.Text != "" {
			sc := bufio.NewScanner(strings.NewReader(r.Text))
			for sc.Scan() {
				line, _, _ := strings.Cut(sc.Text(), "#")
				if line = strings.TrimSpace(line); line != "" {
					lines = append(lines, line)
				}
			}
			l.Format = ""
		}
		for _, s := range lines {
			if p, err := model.ParseRoutingCIDR(strings.Trim(s, "[]")); err == nil {
				l.CIDRs = append(l.CIDRs, p.String())
				if !strings.Contains(s, "/") {
					l.CIDRs[len(l.CIDRs)-1] = strings.Trim(s, "[]")
				}
				continue
			}
			d := strings.ToLower(s)
			if !strings.Contains(d, ":") {
				d = "domain:" + strings.TrimPrefix(strings.TrimPrefix(d, "*."), ".")
			}
			l.Domains = append(l.Domains, d)
		}
		switch {
		case l.ID != "":
		case l.Preset != "":
			l.ID = l.Preset
		case l.URL != "":
			l.ID = nextID("url")
		default:
			l.ID = nextID("list")
		}
		if l.Name == "" && l.URL != "" {
			l.Name = hostOf(l.URL)
		}
		if l.Action == "" {
			return nil, bad("list %d: --action is required", i+1)
		}
		out = append(out, l)
	}
	if err := adminops.CheckRouting(&model.Routing{Lists: out}); err != nil {
		var ae *adminops.Error
		if errors.As(err, &ae) && ae.Code == adminops.CodeBadRequest {
			return nil, bad("%v (this build reads plain ASCII names, addresses and networks only)", err)
		}
		return nil, err
	}
	return out, nil
}
