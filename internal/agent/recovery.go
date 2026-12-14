package agent

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/vless"
)

// RerootRequest is what "kvn-agent reroot" reads on stdin (see agentapi).
type RerootRequest = agentapi.RerootRequest

// Rerooted is what "kvn-agent reroot" reports (see agentapi).
type Rerooted = agentapi.Rerooted

// Reroot moves the node to a new root key (root recovery,
// docs/ARCHITECTURE.md 5.5): it replaces the trust anchor and all records
// in one transaction, after saving a copy of the database to backup. The
// node key, Reality key, usage counters and xray baselines stay, so
// devices keep working and keep their totals. Whoever can write the store,
// i.e. root on the node, can do this; it grants nothing they do not have.
// The agent must not be running: it would overwrite the records.
func Reroot(st *store.Store, backup string, req RerootRequest) (*Rerooted, error) {
	id, err := LoadIdentity(st)
	if err != nil {
		return nil, err
	}
	if len(req.RootKey) != ed25519.PublicKeySize {
		return nil, errors.New("agent: bad root key")
	}
	rep := state.NewReplica(req.RootKey)
	if _, errs := rep.ApplyAll(req.Records); len(errs) > 0 {
		return nil, fmt.Errorf("agent: record does not verify with the new root key: %w", errs[0])
	}
	// The node must stay a member with its own keys.
	view, _ := model.NewView(rep)
	n := view.Nodes[id.NodeID()]
	if n == nil {
		return nil, errors.New("agent: the new records lack this node's record")
	}
	if n.VLESS != nil {
		if pub, err := vless.RealityPublicKey(id.RealityKey); err != nil || pub != n.VLESS.PublicKey {
			return nil, errors.New("agent: the new node record does not match this node's Reality key")
		}
	}
	if err := st.Backup(backup); err != nil {
		return nil, fmt.Errorf("agent: back up the database: %w", err)
	}
	recs := rep.Records()
	if err := st.ReplaceRecords(recs, map[string][]byte{metaRootKey: req.RootKey}); err != nil {
		return nil, err
	}
	return &Rerooted{
		OldClusterID: string(state.KeyIDOf(id.RootKey)),
		ClusterID:    rep.ClusterID(),
		NodeID:       id.NodeID(),
		Backup:       backup,
		Records:      len(recs),
	}, nil
}
