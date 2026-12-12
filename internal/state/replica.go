package state

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
)

var (
	ErrUnknownAuthor = errors.New("state: record author is not a known admin")
	ErrBadSignature  = errors.New("state: bad record signature")
	ErrRevoked       = errors.New("state: record is newer than its author's revocation")
	ErrBadAdmin      = errors.New("state: malformed admin record")
	ErrBadVoucher    = errors.New("state: vouched admin record not admitted")
)

// errVouchLater defers a vouched admin record within ApplyAll until every
// record verifiable without vouching has been applied.
var errVouchLater = errors.New("state: vouched record deferred")

// Voucher lets a key that is not an admin introduce a new admin key: root
// recovery through a node (docs/ARCHITECTURE.md, 5.5). The vouching key
// must be certified by an admin-signed record embedded in the vouched
// admin record, so every replica can verify it without trusting the node
// that produced it. The Voucher decides what counts as a certificate and
// whether the replica's current records admit vouched admins at all (the
// cluster setting). Without a Voucher, vouched records are rejected.
//
// Once applied, a vouched admin is an admin like any other; it can be
// revoked by a KindAdmin tombstone. The root key cannot be revoked.
type Voucher interface {
	// CertifiedKey returns the key that cert (already verified as signed
	// by an admin) certifies for author.
	CertifiedKey(cert Record, author KeyID) (ed25519.PublicKey, error)
	// Admit reports whether the current records allow node to vouch for
	// the admin key id (cluster setting, node still a member). get reads
	// the replica (it must not call Replica methods).
	Admit(get func(kind, id string) (Record, bool), clusterID string, node, id KeyID) error
}

// Stamp is the part of a record a peer needs to decide which side is newer.
type Stamp struct {
	Version HLC   `json:"ver"`
	Author  KeyID `json:"author"`
}

func (s Stamp) newerThan(o Stamp) bool {
	if c := s.Version.Compare(o.Version); c != 0 {
		return c > 0
	}
	return s.Author > o.Author
}

// Digest maps "kind/id" to the stamp of the latest known version.
type Digest map[string]Stamp

type admin struct {
	pub       ed25519.PublicKey
	revoked   bool
	revokedAt HLC
}

// Replica is one node's copy of the cluster configuration.
// The root key is the permanent trust anchor; it delegates to other admins
// through KindAdmin records.
type Replica struct {
	mu      sync.RWMutex
	root    ed25519.PublicKey
	rootID  KeyID
	records map[string]Record
	admins  map[KeyID]admin
	Clock   *Clock
	// Voucher, if set, admits vouched admin records (root recovery).
	Voucher Voucher
}

func NewReplica(root ed25519.PublicKey) *Replica {
	return &Replica{
		root:    root,
		rootID:  KeyIDOf(root),
		records: map[string]Record{},
		admins:  map[KeyID]admin{},
		Clock:   NewClock(),
	}
}

// ClusterID is derived from the root key.
func (r *Replica) ClusterID() string { return string(r.rootID) }

func recKey(kind, id string) string { return kind + "/" + id }

// Apply verifies rec and stores it if it is newer than the stored version.
// It returns whether the replica changed. An older or duplicate valid record
// is not an error.
func (r *Replica) Apply(rec Record) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.apply(rec, true)
}

// adminKey returns the key of a root or admin author for a record of the
// given version.
func (r *Replica) adminKey(author KeyID, v HLC) (ed25519.PublicKey, error) {
	if author == r.rootID {
		return r.root, nil
	}
	a, ok := r.admins[author]
	if !ok {
		return nil, ErrUnknownAuthor
	}
	if a.revoked && v.Compare(a.revokedAt) > 0 {
		return nil, ErrRevoked
	}
	return a.pub, nil
}

// isVouched reports whether rec has the shape of a vouched admin record.
func isVouched(rec *Record) bool {
	return rec.Kind == KindAdmin && !rec.Deleted && len(rec.Payload) > ed25519.PublicKeySize
}

// voucherKey verifies the certificate embedded in a vouched admin record
// and returns the key it certifies for the record's author.
func (r *Replica) voucherKey(rec *Record) (ed25519.PublicKey, error) {
	if r.Voucher == nil {
		return nil, fmt.Errorf("%w: root recovery is not supported here", ErrBadVoucher)
	}
	var cert Record
	if err := json.Unmarshal(rec.Payload[ed25519.PublicKeySize:], &cert); err != nil {
		return nil, fmt.Errorf("%w: bad certificate: %v", ErrBadVoucher, err)
	}
	cpub, err := r.adminKey(cert.Author, cert.Version)
	if err != nil {
		return nil, err // an unknown certificate author may become known later
	}
	if !cert.Verify(cpub) {
		return nil, fmt.Errorf("%w: bad certificate signature", ErrBadVoucher)
	}
	pub, err := r.Voucher.CertifiedKey(cert, rec.Author)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadVoucher, err)
	}
	if KeyIDOf(pub) != rec.Author {
		return nil, fmt.Errorf("%w: certificate is for another key", ErrBadVoucher)
	}
	get := func(kind, id string) (Record, bool) {
		x, ok := r.records[recKey(kind, id)]
		return x, ok
	}
	if err := r.Voucher.Admit(get, string(r.rootID), rec.Author, KeyID(rec.ID)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadVoucher, err)
	}
	return pub, nil
}

// apply verifies and stores one record. Vouched admin records are only
// considered when vouch is set (see ApplyAll).
func (r *Replica) apply(rec Record, vouch bool) (bool, error) {
	pub, err := r.adminKey(rec.Author, rec.Version)
	vouched := false
	if errors.Is(err, ErrUnknownAuthor) && isVouched(&rec) {
		if !vouch {
			return false, errVouchLater
		}
		pub, err = r.voucherKey(&rec)
		vouched = true
	}
	if err != nil {
		return false, err
	}
	if !rec.Verify(pub) {
		return false, ErrBadSignature
	}
	if rec.Kind == KindAdmin {
		n := len(rec.Payload)
		if n < ed25519.PublicKeySize || (n > ed25519.PublicKeySize && !vouched) ||
			string(KeyIDOf(rec.Payload[:ed25519.PublicKeySize])) != rec.ID || rec.ID == string(r.rootID) {
			return false, ErrBadAdmin
		}
	}
	k := recKey(rec.Kind, rec.ID)
	if old, ok := r.records[k]; ok && !rec.newerThan(&old) {
		return false, nil
	}
	r.records[k] = rec
	r.Clock.Observe(rec.Version)
	if rec.Kind == KindAdmin {
		r.admins[KeyID(rec.ID)] = admin{
			pub:       ed25519.PublicKey(rec.Payload[:ed25519.PublicKeySize]),
			revoked:   rec.Deleted,
			revokedAt: rec.Version,
		}
	}
	return true, nil
}

// ApplyAll applies a batch in any order. Records whose author is not yet
// known are retried after the admin records that introduce the author.
// Vouched admin records are considered only once nothing else in the batch
// can be applied, so the cluster setting and certificates they depend on
// are decided by the same records whatever order the batch is in.
// It returns the number of records that changed the replica and one error
// per rejected record.
func (r *Replica) ApplyAll(recs []Record) (int, []error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	applied := 0
	var errs []error
	pending := recs
	// vouch is set for one pass after a pass without progress.
	for vouch := false; len(pending) > 0; {
		var retry []Record
		progress := false
		for _, rec := range pending {
			changed, err := r.apply(rec, vouch)
			switch {
			case errors.Is(err, ErrUnknownAuthor), errors.Is(err, errVouchLater):
				retry = append(retry, rec)
			case err != nil:
				errs = append(errs, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, err))
			case changed:
				applied++
				progress = true
			}
		}
		pending = retry
		if !progress && vouch {
			break
		}
		vouch = !progress
	}
	for _, rec := range pending {
		errs = append(errs, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, ErrUnknownAuthor))
	}
	return applied, errs
}

// Get returns the latest version of a record, including tombstones.
func (r *Replica) Get(kind, id string) (Record, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[recKey(kind, id)]
	return rec, ok
}

// List returns live (not deleted) records of a kind, sorted by ID.
func (r *Replica) List(kind string) []Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Record
	for _, rec := range r.records {
		if rec.Kind == kind && !rec.Deleted {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Digest summarizes the replica for anti-entropy sync.
func (r *Replica) Digest() Digest {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d := make(Digest, len(r.records))
	for k, rec := range r.records {
		d[k] = Stamp{rec.Version, rec.Author}
	}
	return d
}

// Missing returns the records a peer with the given digest lacks or has older.
func (r *Replica) Missing(remote Digest) []Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Record
	for k, rec := range r.records {
		if s, ok := remote[k]; !ok || (Stamp{rec.Version, rec.Author}).newerThan(s) {
			out = append(out, rec)
		}
	}
	return out
}
