package agent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

func netRules() model.Routing {
	return model.Routing{Mode: model.RoutingModeExcept, Lists: []model.RoutingList{
		{ID: "ru-direct", Name: "Russian sites", Action: model.RoutingDirect, Preset: "ru-direct"},
		{ID: "work", Action: model.RoutingProxy, Domains: []string{"domain:example.com"}, CIDRs: []string{"198.51.100.0/24"}},
	}}
}

// profileRecords fetches the device's profile and returns its records of
// kind.
func profileRecords(t *testing.T, h *harness, did string, key []byte, kind string) []state.Record {
	t.Helper()
	code, body := h.call(h.a.ClientHandler(), clientapi.PathProfile, h.signedReq(clientapi.MethodProfile, did, key))
	if code != 200 {
		t.Fatalf("profile: %d %s", code, body)
	}
	var p clientapi.Profile
	if err := clientapi.DecodeStrict(strings.NewReader(string(body)), &p); err != nil {
		t.Fatal(err)
	}
	var out []state.Record
	for _, r := range p.Records {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// The network's rules go to every device with its profile, a tombstone
// too (it takes them away on the device); the agent announces it.
func TestRoutingServedWithProfile(t *testing.T) {
	h := newHarness(t)
	did, tok := h.inviteSetup(h.clock.Now().Add(72 * time.Hour))
	key := newKey()
	if code, _ := h.call(h.a.EnrollHandler(), clientapi.PathEnroll, h.enrollReq(did, tok, key)); code != 200 {
		t.Fatal("enroll")
	}
	h.tick()
	if got := profileRecords(t, h, did, key, model.KindRouting); len(got) != 0 {
		t.Fatalf("routing records before any: %+v", got)
	}
	rec := h.sign(model.KindRouting, h.rep.ClusterID(), netRules(), false)
	h.apply(rec)
	got := profileRecords(t, h, did, key, model.KindRouting)
	if len(got) != 1 || got[0].Version != rec.Version || string(got[0].Payload) != string(rec.Payload) {
		t.Fatalf("profile's routing records: %+v", got)
	}
	del := h.sign(model.KindRouting, h.rep.ClusterID(), nil, true)
	h.apply(del)
	if got := profileRecords(t, h, did, key, model.KindRouting); len(got) != 1 || !got[0].Deleted {
		t.Fatalf("after the deletion: %+v", got)
	}
	info, _ := h.a.Info()
	if !info.Has(agentapi.FeatureRouting) {
		t.Fatalf("features: %v", info.Features)
	}
}

// The admin's write is checked: one record per cluster under its ID, a
// payload that validates and fits.
func TestRoutingApplyChecks(t *testing.T) {
	h := newHarness(t)
	h.apply(h.nodeRecord())
	big := netRules()
	for i := range 1000 {
		big.Lists[1].Domains = append(big.Lists[1].Domains, "domain:"+strings.Repeat("a", 60)+string(rune('a'+i%26))+".example")
	}
	for name, rec := range map[string]state.Record{
		"other id":  h.sign(model.KindRouting, "c-other", netRules(), false),
		"bad mode":  h.sign(model.KindRouting, h.rep.ClusterID(), model.Routing{Mode: "sometimes", Lists: []model.RoutingList{}}, false),
		"too large": h.sign(model.KindRouting, h.rep.ClusterID(), big, false),
		"wide direct": h.sign(model.KindRouting, h.rep.ClusterID(), model.Routing{Lists: []model.RoutingList{
			{ID: "all", Action: model.RoutingDirect, CIDRs: []string{"0.0.0.0/0"}}}}, false),
	} {
		resp := h.a.Apply([]state.Record{rec})
		if len(resp.Rejected) != 1 || resp.Applied != 0 {
			t.Errorf("%s: %+v", name, resp)
		}
		if _, ok := h.a.Replica().Get(rec.Kind, rec.ID); ok {
			t.Errorf("%s: stored", name)
		}
		// Rejections name positions, never sites or URLs.
		for _, r := range resp.Rejected {
			if strings.Contains(r.Error, "example") || strings.Contains(r.Error, "0.0.0.0") {
				t.Errorf("%s: rejection names an entry: %s", name, r.Error)
			}
		}
	}
	good := h.sign(model.KindRouting, h.rep.ClusterID(), netRules(), false)
	h.apply(good)
	// Last writer wins: an older version does not come back.
	newer := netRules()
	newer.Mode = model.RoutingModeOnly
	rec2 := h.sign(model.KindRouting, h.rep.ClusterID(), newer, false)
	h.apply(rec2)
	if resp := h.a.Apply([]state.Record{good}); resp.Applied != 0 {
		t.Fatalf("older version applied: %+v", resp)
	}
	if cur, _ := h.a.Replica().Get(model.KindRouting, h.rep.ClusterID()); cur.Version != rec2.Version {
		t.Fatal("newer version lost")
	}
}

// An agent before M5.4 decodes the routing record as an unknown kind
// (model.Decode: nil, nil). That path — store it, persist it, forward it
// to every neighbour, hand it to no device — is what the record machinery
// guarantees for any kind; a kind this version does not know stands for
// routing here.
func TestUnknownKindStoredAndForwarded(t *testing.T) {
	c := newCluster(t, 2, nil)
	n0, n1 := c.nodes[0], c.nodes[1]
	c.start()
	base := c.base(n0, n1)
	for _, n := range c.nodes {
		c.deliver(n, base...)
	}
	waitFor(t, 5*time.Second, "initial exchange", func() bool { return c.converged() && c.allInSync() })
	future := c.sign("routing_v9", c.rep.ClusterID(), map[string]any{"anything": []string{"new"}}, false)
	routing := c.sign(model.KindRouting, c.rep.ClusterID(), netRules(), false)
	c.deliver(n0, future, routing)
	waitFor(t, 3*time.Second, "records through the neighbour", func() bool { return has(n1, future) && has(n1, routing) })
	// Persisted: the store holds it after a restart.
	recs, err := n1.st.LoadRecords()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(recs, func(r state.Record) bool { return r.Kind == "routing_v9" }) {
		t.Fatal("unknown kind not persisted")
	}
	// A later version replaces it everywhere, a tombstone too.
	del := c.sign("routing_v9", c.rep.ClusterID(), nil, true)
	c.deliver(n1, del)
	waitFor(t, 3*time.Second, "tombstone of the unknown kind", func() bool { return has(n0, del) })
}
