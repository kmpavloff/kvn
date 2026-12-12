package agent

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"kvn/internal/model"
	"kvn/internal/state"
	"kvn/internal/store"
)

// Recovered is what "kvn-agent recover-admin" reports to the admin CLI.
type Recovered struct {
	ClusterID string       `json:"cluster_id"`
	RootKey   []byte       `json:"root_key"`
	NodeID    string       `json:"node_id"`
	AdminID   string       `json:"admin_id"`
	Record    state.Record `json:"record"`
}

// ErrNoCertificate means the node has no node record yet, so it cannot
// vouch for anything.
var ErrNoCertificate = errors.New("agent: this node has no node record (certificate) yet")

// RecoverAdmin builds the record by which this node adds admin key pub
// (root recovery, docs/ARCHITECTURE.md 5.5). Whoever can read the store,
// i.e. root on the node, can do this; the cluster setting decides whether
// the result is accepted, here and on every other replica. The record
// still has to be applied (Agent.Apply or the store).
func RecoverAdmin(st *store.Store, pub ed25519.PublicKey) (*Recovered, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("agent: bad admin public key")
	}
	id, err := LoadIdentity(st)
	if err != nil {
		return nil, err
	}
	recs, err := st.LoadRecords()
	if err != nil {
		return nil, err
	}
	rep := state.NewReplica(id.RootKey)
	rep.Voucher = model.Recovery{}
	rep.ApplyAll(recs)
	adminID := state.KeyIDOf(pub)
	if adminID == state.KeyIDOf(id.RootKey) {
		return nil, errors.New("agent: that is the root key, which needs no recovery")
	}
	cert, ok := rep.Get(model.KindNode, id.NodeID())
	if !ok || cert.Deleted {
		return nil, ErrNoCertificate
	}
	if err := (model.Recovery{}).Admit(rep.Get, rep.ClusterID(), state.KeyID(id.NodeID()), adminID); err != nil {
		return nil, err
	}
	rec, err := model.VouchAdmin(cert, id.NodeKey, pub, rep.Clock.Now())
	if err != nil {
		return nil, err
	}
	// Self-check with the same rules every replica applies.
	if _, err := rep.Apply(rec); err != nil {
		return nil, fmt.Errorf("agent: vouched record does not verify: %w", err)
	}
	return &Recovered{
		ClusterID: rep.ClusterID(),
		RootKey:   id.RootKey,
		NodeID:    id.NodeID(),
		AdminID:   string(adminID),
		Record:    rec,
	}, nil
}
