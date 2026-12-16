package model

import (
	"kvn/internal/state"
)

// AdminInfo describes one admin key known to a replica.
type AdminInfo struct {
	ID      string
	Root    bool
	Revoked bool
}

// Admins lists the root key and every admin record, revoked ones included.
func Admins(rep *state.Replica) []AdminInfo {
	out := []AdminInfo{{ID: rep.ClusterID(), Root: true}}
	for _, rec := range rep.Records() {
		if rec.Kind == state.KindAdmin {
			out = append(out, AdminInfo{ID: rec.ID, Revoked: rec.Deleted})
		}
	}
	return out
}

// Reroot plans the move of a node's records to a new root key (root
// recovery, docs/ARCHITECTURE.md 5.5): it returns the records to re-sign
// with the new root, unsigned, with the same kind, ID and payload, and the
// admin keys that lose access. Admin records are not carried over (the new
// root grants anew), tombstones neither (nothing older can come back in the
// new cluster), and the cluster settings record moves to the new cluster
// ID. The peering record is not carried over either: the owner of the lost
// root knew its credential, so the new home issues a new one on its first
// network command (docs/M3.md, 7.6).
func Reroot(recs []state.Record, oldClusterID, newClusterID string) (carry []state.Record, dropped []string) {
	for _, r := range recs {
		switch {
		case r.Kind == state.KindAdmin:
			if !r.Deleted {
				dropped = append(dropped, r.ID)
			}
			continue
		case r.Deleted, r.Kind == KindPeering:
			continue
		case r.Kind == KindCluster && r.ID != oldClusterID:
			continue
		case r.Kind == KindCluster:
			r.ID = newClusterID
		}
		carry = append(carry, state.Record{Kind: r.Kind, ID: r.ID, Payload: r.Payload})
	}
	return carry, dropped
}
