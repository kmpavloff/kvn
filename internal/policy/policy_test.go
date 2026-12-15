package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"kvn/internal/model"
	"kvn/internal/state"
)

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	at := func(s int) time.Time { return now.Add(time.Duration(s) * time.Second) }
	dev := func(c string, created time.Time) *model.Device {
		return &model.Device{ClientID: c, CreatedAt: created, VLESSUUID: model.NewUUID()}
	}
	v := &model.View{
		Policies: map[string]*model.Policy{
			"p-quota":   {QuotaBytes: 1000, Period: model.PeriodMonth},
			"p-expired": {ExpiresAt: &past},
			"p-future":  {ExpiresAt: &future},
			"p-two":     {MaxDevices: 2},
		},
		Clients: map[string]*model.Client{
			"active":  {Status: model.ClientActive},
			"paused":  {Status: model.ClientPaused},
			"revoked": {Status: model.ClientRevoked},
			"quota":   {Status: model.ClientActive, PolicyID: "p-quota"},
			"expired": {Status: model.ClientActive, PolicyID: "p-expired"},
			"future":  {Status: model.ClientActive, PolicyID: "p-future"},
			"two":     {Status: model.ClientActive, PolicyID: "p-two"},
			"nopol":   {Status: model.ClientActive, PolicyID: "p-missing"},
		},
		Devices: map[string]*model.Device{
			"d-active":  dev("active", at(0)),
			"d-paused":  dev("paused", at(0)),
			"d-revoked": dev("revoked", at(0)),
			"d-quota1":  dev("quota", at(0)),
			"d-quota2":  dev("quota", at(1)),
			"d-expired": dev("expired", at(0)),
			"d-future":  dev("future", at(0)),
			// Inserted out of order: creation time decides who fits the limit.
			"d-two-c":  dev("two", at(3)),
			"d-two-a":  dev("two", at(1)),
			"d-two-b":  dev("two", at(2)),
			"d-orphan": dev("ghost", at(0)),
			"d-nopol":  dev("nopol", at(0)),
		},
	}
	usage := state.NewUsageSet()
	period := model.Period(now)
	usage.Add(state.UsageKey{Node: "n1", Device: "d-quota1", Period: period}, 300, 300)
	usage.Add(state.UsageKey{Node: "n2", Device: "d-quota2", Period: period}, 200, 200)
	// Last month's traffic does not count.
	usage.Add(state.UsageKey{Node: "n1", Device: "d-quota1", Period: "2026-11"}, 1e9, 1e9)

	want := map[string]string{
		"d-active": ReasonOK, "d-paused": ReasonPaused, "d-revoked": ReasonRevoked,
		"d-quota1": ReasonQuota, "d-quota2": ReasonQuota,
		"d-expired": ReasonExpired, "d-future": ReasonOK,
		"d-two-a": ReasonOK, "d-two-b": ReasonOK, "d-two-c": ReasonDeviceLimit,
		"d-orphan": ReasonNoClient, "d-nopol": ReasonNoPolicy,
	}
	got := Evaluate(v, usage, now)
	for id, reason := range want {
		d := got[id]
		if d.Reason != reason || d.Allowed != (reason == ReasonOK) {
			t.Errorf("%s: got %+v, want reason %q", id, d, reason)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d decisions, want %d", len(got), len(want))
	}
	// Just under the quota is allowed.
	usage2 := state.NewUsageSet()
	usage2.Add(state.UsageKey{Node: "n1", Device: "d-quota1", Period: period}, 999, 0)
	if !Evaluate(v, usage2, now)["d-quota1"].Allowed {
		t.Error("999/1000 bytes should be allowed")
	}
	if CanAddDevice(v, "two") || !CanAddDevice(v, "active") || CanAddDevice(v, "ghost") || CanAddDevice(v, "nopol") {
		t.Error("CanAddDevice")
	}
}

// A revoked device's traffic this period still counts for its client (the
// tombstone names it): revoking a lost phone neither lowers the client's
// total nor gives quota back. The view reads it from the replica.
func TestRevokedDeviceUsageCounts(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rep := state.NewReplica(pub)
	sign := func(kind, id string, payload any, deleted bool) {
		t.Helper()
		body, _ := json.Marshal(payload)
		if payload == nil {
			body = nil
		}
		rec := state.Record{Kind: kind, ID: id, Version: rep.Clock.Now(), Deleted: deleted, Payload: body}
		rec.Sign(priv)
		if _, err := rep.Apply(rec); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	sign(model.KindPolicy, "p-1", model.Policy{QuotaBytes: 700, Period: model.PeriodMonth}, false)
	sign(model.KindClient, "c-1", model.Client{Name: "alice", PolicyID: "p-1", Status: model.ClientActive}, false)
	sign(model.KindClient, "c-2", model.Client{Name: "bob", Status: model.ClientActive}, false)
	for _, id := range []string{"d-1", "d-2", "d-old"} {
		sign(model.KindDevice, id, model.Device{ClientID: "c-1", CreatedAt: now, VLESSUUID: model.NewUUID()}, false)
	}
	sign(model.KindDevice, "d-b", model.Device{ClientID: "c-2", CreatedAt: now, VLESSUUID: model.NewUUID()}, false)
	usage := state.NewUsageSet()
	period := model.Period(now)
	for id, n := range map[string]uint64{"d-1": 100, "d-2": 300, "d-old": 50, "d-b": 7} {
		usage.Add(state.UsageKey{Node: "n1", Device: id, Period: period}, n, n)
	}
	sign(model.KindDevice, "d-2", model.DeviceTombstone{ClientID: "c-1"}, true)
	// A tombstone without the client (signed before M2): counts for nobody.
	sign(model.KindDevice, "d-old", nil, true)
	v, _ := model.NewView(rep)
	if v.Devices["d-2"] != nil || v.RevokedDevices["d-2"] != "c-1" || len(v.RevokedDevices) != 1 {
		t.Fatalf("view: devices %v revoked %v", v.Devices, v.RevokedDevices)
	}
	if got := ClientUsage(v, usage, "c-1", period); got != 800 {
		t.Fatalf("client total = %d, want 800 (revoked d-2 included)", got)
	}
	if got := ClientUsage(v, usage, "c-2", period); got != 14 {
		t.Fatalf("other client = %d", got)
	}
	// The quota sees it too; the device limit does not count the revoked.
	if Evaluate(v, usage, now)["d-1"].Reason != ReasonQuota {
		t.Fatal("revoking a device gave the quota back")
	}
	if len(v.ClientDevices("c-1")) != 1 {
		t.Fatal("revoked device counted as a device")
	}
}
