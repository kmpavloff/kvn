package model

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"kvn/internal/state"
)

// Root recovery (docs/ARCHITECTURE.md, 5.5): an admin who lost every admin
// key but has root on a node adds a new admin key through the node. The
// node signs a vouched state.KindAdmin record with its own key and embeds
// its node record, which an admin signed and which binds the node key to
// the node ID (the node certificate). Every replica can check that chain
// and the cluster setting, so the result is verifiable cluster-wide.
// Anyone with root on a node can read the node key, so while the setting
// is enabled, root on any node is equivalent to a cluster admin.

// ErrRootRecoveryDisabled means the cluster setting forbids root recovery.
var ErrRootRecoveryDisabled = errors.New("root recovery is disabled in the cluster settings")

// ErrVoucherRemoved means the vouching node was removed from the cluster.
var ErrVoucherRemoved = errors.New("the vouching node was removed from the cluster")

// Recovery implements state.Voucher for kvn records.
type Recovery struct{}

// CertifiedKey accepts a live node record whose ID is the vouching key.
func (Recovery) CertifiedKey(cert state.Record, author state.KeyID) (ed25519.PublicKey, error) {
	if cert.Kind != KindNode || cert.ID != string(author) || cert.Deleted {
		return nil, errors.New("certificate is not the node record of the signing key")
	}
	e, err := Decode(cert)
	if err != nil {
		return nil, err
	}
	n, ok := e.(*Node)
	if !ok {
		return nil, errors.New("certificate is not a node record")
	}
	return ed25519.PublicKey(n.NodeKey), nil
}

// Admit decides by the replica's current records: the vouch is refused
// while root recovery is disabled or when the vouching node has been
// removed (its node record is a tombstone), unless the admin key is listed
// in the cluster record's RecoveredAdmins (admitted before, kept on
// purpose). A replica with no record at all for the node relies on the
// embedded certificate: a removed node's tombstone is never dropped and
// is part of every full sync, and ApplyAll applies it before any vouch;
// refusing "no record" would lock out an admin that re-signed its own
// voucher's node record (that record waits for the admin it depends on).
func (Recovery) Admit(get func(kind, id string) (state.Record, bool), clusterID string, node, id state.KeyID) error {
	c, err := ClusterSettings(get, clusterID)
	if err != nil {
		return err
	}
	if slices.Contains(c.RecoveredAdmins, string(id)) {
		return nil
	}
	if c.RootRecoveryDisabled {
		return ErrRootRecoveryDisabled
	}
	if n, ok := get(KindNode, string(node)); ok && n.Deleted {
		return ErrVoucherRemoved
	}
	return nil
}

// RecoveredAdmins returns the live admin keys that were added through
// root recovery, sorted. Admin commands list them in the cluster record
// so they stay valid whatever happens to the setting or their node.
func RecoveredAdmins(src AdminSource) []string {
	var out []string
	for _, a := range Admins(src) {
		if a.VouchedBy != "" && !a.Revoked {
			out = append(out, a.ID)
		}
	}
	return out
}

// ClusterSettings returns the current cluster record's settings, or the
// defaults if there is none.
func ClusterSettings(get func(kind, id string) (state.Record, bool), clusterID string) (*Cluster, error) {
	rec, ok := get(KindCluster, clusterID)
	if !ok || rec.Deleted {
		return &Cluster{}, nil
	}
	e, err := Decode(rec)
	if err != nil {
		return nil, fmt.Errorf("cluster settings: %w", err)
	}
	return e.(*Cluster), nil
}

// VouchAdmin builds the record by which a node adds admin key pub. nodeRec
// is the node's own record (its certificate) and nodeKey its private key.
func VouchAdmin(nodeRec state.Record, nodeKey ed25519.PrivateKey, pub ed25519.PublicKey, v state.HLC) (state.Record, error) {
	if len(pub) != ed25519.PublicKeySize {
		return state.Record{}, errors.New("bad admin public key")
	}
	cert, err := json.Marshal(nodeRec)
	if err != nil {
		return state.Record{}, err
	}
	rec := state.Record{
		Kind:    state.KindAdmin,
		ID:      string(state.KeyIDOf(pub)),
		Version: v,
		Payload: append(append([]byte{}, pub...), cert...),
	}
	rec.Sign(nodeKey)
	return rec, nil
}

// AdminInfo describes one admin key known to a replica.
type AdminInfo struct {
	ID      string
	Root    bool
	Revoked bool
	// VouchedBy is the node that added the key through root recovery.
	VouchedBy string
	// AddedBy is the key that signed the current admin record.
	AddedBy string
}

// AdminSource is the subset of state.Replica Admins needs.
type AdminSource interface {
	ClusterID() string
	Get(kind, id string) (state.Record, bool)
	Digest() state.Digest
}

// Admins lists the root key and every admin record, revoked ones included.
func Admins(src AdminSource) []AdminInfo {
	out := []AdminInfo{{ID: src.ClusterID(), Root: true}}
	var ids []string
	for k := range src.Digest() {
		if id, ok := strings.CutPrefix(k, state.KindAdmin+"/"); ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		rec, ok := src.Get(state.KindAdmin, id)
		if !ok {
			continue
		}
		info := AdminInfo{ID: id, Revoked: rec.Deleted, AddedBy: string(rec.Author)}
		if len(rec.Payload) > ed25519.PublicKeySize {
			info.VouchedBy = string(rec.Author)
		}
		out = append(out, info)
	}
	return out
}
