package adminops

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"kvn/internal/agentapi"
	"kvn/internal/model"
)

func testRules() *model.Routing {
	return &model.Routing{Mode: model.RoutingModeExcept, Lists: []model.RoutingList{
		{ID: "ru-direct", Action: model.RoutingDirect, Preset: "ru-direct"},
		{ID: "work", Name: "Work", Action: model.RoutingProxy, Domains: []string{"domain:example.com"}},
	}}
}

func serverRouting(st *RoutingState) map[string]string {
	out := map[string]string{}
	for _, s := range st.Servers {
		switch {
		case s.Routing == nil:
			out[s.Name] = "unknown"
		case *s.Routing:
			out[s.Name] = "yes"
		default:
			out[s.Name] = "no"
		}
	}
	return out
}

// The network's rules: signed, delivered to every server, read back after
// a sync; the same rules again sign nothing; a bad record is refused
// before anything is signed; the servers say whether they hand the rules
// out (an agent before M5.4 does not); clearing signs a tombstone.
func TestRoutingSetGet(t *testing.T) {
	c := newOpsCluster(t, "vps1", "vps2")
	st, err := c.a.RoutingGet(c.ctx)
	if err != nil || st.Routing != nil || st.Unreadable {
		t.Fatalf("before: %+v %v", st, err)
	}
	if got := serverRouting(st); got["vps1"] != "yes" || got["vps2"] != "yes" {
		t.Fatalf("servers: %v", got)
	}
	c.log.text()
	st, err = c.a.RoutingSet(c.ctx, func(cur *model.Routing) (*model.Routing, error) {
		if cur != nil {
			t.Fatalf("current rules: %+v", cur)
		}
		return testRules(), nil
	})
	if err != nil || st.Delivery == nil || *st.Delivery != (Delivery{Delivered: 2, Servers: 2}) {
		t.Fatalf("set: %+v %v", st, err)
	}
	if !strings.Contains(c.log.text(), "delivered to 2 of 2 servers") {
		t.Fatal("no delivery line")
	}
	rep, _ := c.h.Replica()
	rec, _ := rep.Get(model.KindRouting, rep.ClusterID())
	for _, name := range []string{"vps1", "vps2"} {
		got, ok := c.agent(name).Replica().Get(model.KindRouting, rep.ClusterID())
		if !ok || got.Version != rec.Version {
			t.Fatalf("%s lacks the rules", name)
		}
	}
	st, err = c.a.RoutingGet(c.ctx)
	if err != nil || st.Routing == nil || st.Routing.Mode != model.RoutingModeExcept || len(st.Routing.Lists) != 2 || st.UpdatedAt.IsZero() || st.Author == "" {
		t.Fatalf("get: %+v %v", st, err)
	}

	// The same rules: nothing new.
	if _, err := c.a.RoutingSet(c.ctx, func(cur *model.Routing) (*model.Routing, error) { return cur, nil }); err != nil {
		t.Fatal(err)
	}
	rep, _ = c.h.Replica()
	if again, _ := rep.Get(model.KindRouting, rep.ClusterID()); again.Version != rec.Version {
		t.Fatal("unchanged rules signed again")
	}

	// Refused before signing: a URL, a limit, a bad entry.
	for code, bad := range map[string]*model.Routing{
		CodeURLRefused:    {Lists: []model.RoutingList{{ID: "u", Action: model.RoutingProxy, URL: "https://10.0.0.1/list"}}},
		CodeLimitExceeded: {Lists: slices.Repeat([]model.RoutingList{{ID: "x", Action: model.RoutingProxy, Preset: "ru-blocked"}}, 17)},
		CodeBadRequest:    {Lists: []model.RoutingList{{ID: "x", Action: model.RoutingDirect, CIDRs: []string{"0.0.0.0/0"}}}},
	} {
		if _, err := c.a.RoutingSet(c.ctx, func(*model.Routing) (*model.Routing, error) { return bad, nil }); CodeOf(err) != code {
			t.Errorf("%s: %v", code, err)
		}
	}
	rep, _ = c.h.Replica()
	if again, _ := rep.Get(model.KindRouting, rep.ClusterID()); again.Version != rec.Version {
		t.Fatal("a refused change was signed")
	}

	// vps2 runs an agent before M5.4: its info has no "routing".
	ag := c.agent("vps2")
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/info" {
			info, _ := ag.Info()
			info.Features = slices.DeleteFunc(info.Features, func(f string) bool { return f == agentapi.FeatureRouting })
			json.NewEncoder(w).Encode(info)
			return
		}
		ag.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(old.Close)
	c.mu.Lock()
	c.addrs["vps2"] = old.Listener.Addr().String()
	c.mu.Unlock()
	st, _ = c.a.RoutingGet(c.ctx)
	if got := serverRouting(st); got["vps1"] != "yes" || got["vps2"] != "no" {
		t.Fatalf("servers with an old agent: %v", got)
	}
	// Not reached, and no report of it held by the others: unknown.
	c.setDown("vps2", true)
	st, _ = c.a.RoutingGet(c.ctx)
	if got := serverRouting(st); got["vps2"] != "unknown" {
		t.Fatalf("servers with vps2 down: %v", got)
	}
	c.setDown("vps2", false)

	// Removing every list and the mode deletes the rules.
	st, err = c.a.RoutingSet(c.ctx, func(cur *model.Routing) (*model.Routing, error) { return &model.Routing{}, nil })
	if err != nil || st.Routing != nil || st.Delivery == nil || st.Delivery.Delivered != 2 {
		t.Fatalf("clear: %+v %v", st, err)
	}
	if got, ok := c.agent("vps1").Replica().Get(model.KindRouting, rep.ClusterID()); !ok || !got.Deleted {
		t.Fatalf("vps1 after the clear: %+v", got)
	}
	// Nothing to clear: nothing signed.
	rep, _ = c.h.Replica()
	tomb, _ := rep.Get(model.KindRouting, rep.ClusterID())
	if _, err := c.a.RoutingSet(c.ctx, func(*model.Routing) (*model.Routing, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	rep, _ = c.h.Replica()
	if again, _ := rep.Get(model.KindRouting, rep.ClusterID()); again.Version != tomb.Version {
		t.Fatal("a second tombstone was signed")
	}
	if revokeGroup(model.KindRouting) != RevokeService {
		t.Fatal("routing is not a service record for revocation")
	}
}
