// Package policy decides which devices may currently use the VPN, from the
// decoded configuration and the replicated traffic counters.
package policy

import (
	"time"

	"kvn/internal/model"
	"kvn/internal/state"
)

// Reasons a device is disabled.
const (
	ReasonOK            = ""
	ReasonNoClient      = "client missing"
	ReasonPaused        = "client paused"
	ReasonRevoked       = "client revoked"
	ReasonNoPolicy      = "policy missing"
	ReasonExpired       = "expired"
	ReasonQuota         = "quota exceeded"
	ReasonDeviceLimit   = "over device limit"
	ReasonUnknownStatus = "unknown client status"
)

// Decision is the verdict for one device.
type Decision struct {
	Allowed bool
	Reason  string
}

// UsageSource is the subset of state.UsageSet the evaluator needs.
type UsageSource interface {
	Total(device, period string) state.Usage
}

// ClientUsage sums up+down traffic of all the client's devices across all
// nodes for a period, revoked devices included (when their tombstone names
// the client): revoking a lost or replaced device must not hand the client
// its traffic back or shrink the total it sees.
func ClientUsage(v *model.View, u UsageSource, clientID, period string) uint64 {
	var total uint64
	for _, id := range v.ClientDevices(clientID) {
		t := u.Total(id, period)
		total += t.Up + t.Down
	}
	for id, cid := range v.RevokedDevices {
		if cid == clientID {
			t := u.Total(id, period)
			total += t.Up + t.Down
		}
	}
	return total
}

// Evaluate returns a decision for every live device in the view.
func Evaluate(v *model.View, u UsageSource, now time.Time) map[string]Decision {
	period := model.Period(now)
	out := make(map[string]Decision, len(v.Devices))
	clientIDs := map[string]bool{}
	for id, d := range v.Devices {
		if _, ok := v.Clients[d.ClientID]; !ok {
			out[id] = Decision{Reason: ReasonNoClient}
			continue
		}
		clientIDs[d.ClientID] = true
	}
	for cid := range clientIDs {
		c := v.Clients[cid]
		devs := v.ClientDevices(cid)
		reason := clientReason(v, u, cid, c, period, now)
		p, _ := v.PolicyOf(c)
		for i, id := range devs {
			switch {
			case reason != ReasonOK:
				out[id] = Decision{Reason: reason}
			case p.MaxDevices > 0 && i >= p.MaxDevices:
				out[id] = Decision{Reason: ReasonDeviceLimit}
			default:
				out[id] = Decision{Allowed: true}
			}
		}
	}
	return out
}

func clientReason(v *model.View, u UsageSource, cid string, c *model.Client, period string, now time.Time) string {
	switch c.Status {
	case model.ClientActive:
	case model.ClientPaused:
		return ReasonPaused
	case model.ClientRevoked:
		return ReasonRevoked
	default:
		return ReasonUnknownStatus
	}
	p, ok := v.PolicyOf(c)
	if !ok {
		return ReasonNoPolicy
	}
	if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
		return ReasonExpired
	}
	if p.QuotaBytes > 0 && ClientUsage(v, u, cid, period) >= p.QuotaBytes {
		return ReasonQuota
	}
	return ReasonOK
}

// CanAddDevice reports whether a new device may be registered for a client
// without exceeding its device limit. The view must not contain the new device.
func CanAddDevice(v *model.View, clientID string) bool {
	c, ok := v.Clients[clientID]
	if !ok {
		return false
	}
	p, ok := v.PolicyOf(c)
	if !ok {
		return false
	}
	return p.MaxDevices == 0 || len(v.ClientDevices(clientID)) < p.MaxDevices
}
