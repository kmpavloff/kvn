package state

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

// ErrNotRoot means an operation needs the cluster root key.
var ErrNotRoot = errors.New("state: only the root key grants and revokes admin keys")

func (r *Replica) checkRoot(signer ed25519.PrivateKey) error {
	if KeyIDOf(signer.Public().(ed25519.PublicKey)) != r.rootID {
		return ErrNotRoot
	}
	return nil
}

// SignGrant returns a root-signed grant of admin rights to pub, versioned
// by the replica's clock. It is not applied. A revoked key is refused:
// revocation is permanent, a person gets a new key instead.
func (r *Replica) SignGrant(root ed25519.PrivateKey, pub ed25519.PublicKey) (Record, error) {
	if err := r.checkRoot(root); err != nil {
		return Record{}, err
	}
	id := KeyIDOf(pub)
	if id == r.rootID || len(pub) != ed25519.PublicKeySize {
		return Record{}, ErrBadAdmin
	}
	if cur, ok := r.Get(KindAdmin, string(id)); ok && cur.Deleted {
		return Record{}, fmt.Errorf("%w: %s (issue a new key instead)", ErrRevoked, id)
	}
	rec := Record{Kind: KindAdmin, ID: string(id), Version: r.Clock.Now(), Payload: append([]byte{}, pub...)}
	rec.Sign(root)
	return rec, nil
}

// AuthoredBy returns the stored records signed by key, sorted by kind and
// ID.
func (r *Replica) AuthoredBy(key KeyID) []Record {
	var out []Record
	for _, rec := range r.Records() {
		if rec.Author == key {
			out = append(out, rec)
		}
	}
	return out
}

// PlanRevoke returns the records that revoke admin key target: first the
// root-signed tombstone of its grant, then, unless discard, every record
// target authored (tombstones included), re-signed by the root key with the
// same content and a new version. What is not re-signed disappears from
// every replica the tombstone reaches. Nothing is applied.
func (r *Replica) PlanRevoke(root ed25519.PrivateKey, target KeyID, discard bool) ([]Record, error) {
	return r.PlanRevokeKeep(root, target, func(Record) bool { return !discard })
}

// PlanRevokeKeep is PlanRevoke that re-signs only the records of target
// for which keep returns true (called once per record, in the order of
// AuthoredBy); the others disappear like with discard.
func (r *Replica) PlanRevokeKeep(root ed25519.PrivateKey, target KeyID, keep func(Record) bool) ([]Record, error) {
	if err := r.checkRoot(root); err != nil {
		return nil, err
	}
	if target == r.rootID {
		return nil, errors.New("state: the root key cannot be revoked")
	}
	grant, ok := r.Get(KindAdmin, string(target))
	if !ok {
		return nil, fmt.Errorf("state: no admin key %s", target)
	}
	if grant.Deleted {
		return nil, fmt.Errorf("%w: %s is already revoked", ErrRevoked, target)
	}
	sign := func(was Record, deleted bool) Record {
		rec := Record{Kind: was.Kind, ID: was.ID, Version: r.Clock.Now(), Deleted: deleted, Payload: was.Payload}
		rec.Sign(root)
		return rec
	}
	plan := []Record{sign(grant, true)}
	for _, rec := range r.AuthoredBy(target) {
		if keep(rec) {
			plan = append(plan, sign(rec, rec.Deleted))
		}
	}
	return plan, nil
}
