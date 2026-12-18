package model

import (
	"encoding/json"
	"sort"

	"kvn/internal/state"
)

// View is a decoded snapshot of the live configuration records.
type View struct {
	ClusterName string
	// Cluster is the cluster settings record (nil before the first one).
	Cluster *Cluster
	// Peering is the node-to-node credential (nil: none yet; nodes do not
	// exchange records). Only the record whose ID is the cluster ID counts
	// when the source knows its cluster ID.
	Peering *Peering
	// Routing is the network's split tunnelling rules (nil: none, or a
	// record this version cannot read — RoutingErr says why). As for
	// Peering, only the record whose ID is the cluster ID counts when the
	// source knows its cluster ID.
	Routing    *Routing
	RoutingErr error
	Nodes      map[string]*Node
	Policies   map[string]*Policy
	Clients    map[string]*Client
	Devices    map[string]*Device
	// RevokedDevices maps deleted devices to their client, from tombstones
	// that name it (DeviceTombstone).
	RevokedDevices map[string]string
	// RemovedNodes are removed nodes whose tombstone carries their node
	// key (NodeTombstone): their reports and enrollment observations stay
	// verifiable. A node whose record is live again is not in it.
	RemovedNodes map[string]*NodeTombstone
	// CompromisedNodes maps nodes removed as compromised to their name:
	// what they signed is dropped and refused.
	CompromisedNodes map[string]string
}

// Source is the subset of state.Replica a View is built from.
type Source interface {
	List(kind string) []state.Record
}

// NewView decodes all live entity records. Records that fail to decode are
// skipped and reported; they stay in the replica so a newer valid version
// can replace them.
func NewView(src Source) (*View, []error) {
	v := &View{
		Nodes:    map[string]*Node{},
		Policies: map[string]*Policy{},
		Clients:  map[string]*Client{},
		Devices:  map[string]*Device{},

		RevokedDevices:   map[string]string{},
		RemovedNodes:     map[string]*NodeTombstone{},
		CompromisedNodes: map[string]string{},
	}
	if all, ok := src.(interface{ Records() []state.Record }); ok {
		for _, rec := range all.Records() {
			if !rec.Deleted || len(rec.Payload) == 0 {
				continue
			}
			switch rec.Kind {
			case KindDevice:
				var t DeviceTombstone
				if json.Unmarshal(rec.Payload, &t) == nil && ValidID(t.ClientID) {
					v.RevokedDevices[rec.ID] = t.ClientID
				}
			case KindNode:
				if t, ok := DecodeNodeTombstone(rec); ok {
					if t.Compromised {
						v.CompromisedNodes[rec.ID] = t.Name
					} else if t.NodeKey != nil {
						v.RemovedNodes[rec.ID] = t
					}
				}
			}
		}
	}
	clusterID := ""
	if c, ok := src.(interface{ ClusterID() string }); ok {
		clusterID = c.ClusterID()
	}
	var errs []error
	for _, kind := range []string{KindCluster, KindNode, KindPolicy, KindClient, KindDevice, KindPeering, KindRouting} {
		for _, rec := range src.List(kind) {
			if (kind == KindPeering || kind == KindRouting) && clusterID != "" && rec.ID != clusterID {
				continue
			}
			e, err := Decode(rec)
			if err != nil {
				if kind == KindRouting {
					v.RoutingErr = err
				}
				errs = append(errs, err)
				continue
			}
			switch x := e.(type) {
			case *Cluster:
				v.ClusterName = x.Name
				v.Cluster = x
			case *Node:
				v.Nodes[rec.ID] = x
			case *Policy:
				v.Policies[rec.ID] = x
			case *Client:
				v.Clients[rec.ID] = x
			case *Device:
				v.Devices[rec.ID] = x
			case *Peering:
				v.Peering = x
			case *Routing:
				v.Routing = x
			}
		}
	}
	return v, errs
}

// DecodeNodeTombstone reads the payload of a node's tombstone. ok is
// false for anything else, or a payload it cannot read. A key that does
// not match the record ID is dropped (the tombstone counts as one without
// a key); a compromised node's tombstone never yields a key.
func DecodeNodeTombstone(rec state.Record) (*NodeTombstone, bool) {
	if rec.Kind != KindNode || !rec.Deleted || len(rec.Payload) == 0 || !ValidID(rec.ID) {
		return nil, false
	}
	var t NodeTombstone
	if json.Unmarshal(rec.Payload, &t) != nil {
		return nil, false
	}
	if t.Compromised || len(t.NodeKey) != 32 || string(state.KeyIDOf(t.NodeKey)) != rec.ID {
		t.NodeKey = nil
	}
	return &t, true
}

// ClientDevices returns the IDs of a client's live devices ordered by
// creation time, then ID. The order decides which devices fit the limit.
func (v *View) ClientDevices(clientID string) []string {
	var ids []string
	for id, d := range v.Devices {
		if d.ClientID == clientID {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := v.Devices[ids[i]], v.Devices[ids[j]]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return ids[i] < ids[j]
	})
	return ids
}

// PolicyOf returns the client's policy. A client without a policy ID gets an
// empty (unlimited) policy; ok is false if the referenced policy is missing.
func (v *View) PolicyOf(c *Client) (p *Policy, ok bool) {
	if c.PolicyID == "" {
		return &Policy{}, true
	}
	p, ok = v.Policies[c.PolicyID]
	return p, ok
}
