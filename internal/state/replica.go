package state

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
)

var (
	ErrUnknownAuthor = errors.New("state: record author is not a granted admin")
	ErrBadSignature  = errors.New("state: bad record signature")
	ErrRevoked       = errors.New("state: admin key is revoked")
	ErrBadAdmin      = errors.New("state: admin records carry the granted key and are signed by the root key")
)

// Stamp identifies a stored record version for anti-entropy sync.
type Stamp struct {
	Version HLC   `json:"ver"`
	Author  KeyID `json:"author"`
	// Deleted is compared first for admin records: a revocation beats a
	// live grant whatever their versions.
	Deleted bool `json:"del,omitempty"`
	// Hash tells apart two different records with the same version and
	// author.
	Hash string `json:"h,omitempty"`
}

func stampOf(r *Record) Stamp {
	sum := sha256.Sum256(append(r.signingBytes(), r.Sig...))
	return Stamp{r.Version, r.Author, r.Deleted, hex.EncodeToString(sum[:8])}
}

// wins reports whether a record with stamp s replaces one with stamp o
// under the same key. It is a total order, so replicas converge.
func (s Stamp) wins(o Stamp, admin bool) bool {
	if admin && s.Deleted != o.Deleted {
		return s.Deleted
	}
	if c := s.Version.Compare(o.Version); c != 0 {
		return c > 0
	}
	if s.Author != o.Author {
		return s.Author > o.Author
	}
	return s.Hash > o.Hash
}

// Digest maps "kind/id" to the stamp of the stored record.
type Digest map[string]Stamp

// Replica is one node's copy of the cluster configuration: one record per
// kind and ID, the newest wins (docs/ARCHITECTURE.md, 4.2).
//
// Trust never depends on versions, which the signer chooses:
//
//   - The root key is the trust anchor; only it signs admin records
//     (grants and revocations).
//   - Any other record is stored only if its author is the root key or
//     holds a live grant.
//   - A revocation is permanent: it beats a grant of the same key whatever
//     the versions, and storing it drops every record the key authored.
//
// So the replica holds a record only while it holds its author's grant,
// and Missing ships the grant whenever a peer lacks it.
type Replica struct {
	mu      sync.RWMutex
	root    ed25519.PublicKey
	rootID  KeyID
	records map[string]Record
	Clock   *Clock
}

func NewReplica(root ed25519.PublicKey) *Replica {
	return &Replica{root: root, rootID: KeyIDOf(root), records: map[string]Record{}, Clock: NewClock()}
}

// ClusterID is derived from the root key.
func (r *Replica) ClusterID() string { return string(r.rootID) }

func recKey(kind, id string) string { return kind + "/" + id }

// Apply verifies rec and stores it if it wins over the stored record. It
// returns whether the replica changed; an older or duplicate valid record
// is not an error. A record whose author's grant has not arrived yet fails
// with ErrUnknownAuthor (sync delivers it again together with the grant).
func (r *Replica) Apply(rec Record) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.apply(rec)
}

// ApplyAll applies a batch, admin records first, so the result does not
// depend on the order within the batch. It returns the number of records
// that changed the replica and one error per rejected record.
func (r *Replica) ApplyAll(recs []Record) (int, []error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	var errs []error
	for _, admins := range []bool{true, false} {
		for _, rec := range recs {
			if (rec.Kind == KindAdmin) != admins {
				continue
			}
			changed, err := r.apply(rec)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", rec.Kind, rec.ID, err))
			}
			if changed {
				n++
			}
		}
	}
	return n, errs
}

// authorKey returns the key rec must be signed with.
func (r *Replica) authorKey(rec *Record) (ed25519.PublicKey, error) {
	if rec.Author == r.rootID {
		return r.root, nil
	}
	if rec.Kind == KindAdmin {
		return nil, ErrBadAdmin
	}
	g, ok := r.records[recKey(KindAdmin, string(rec.Author))]
	if !ok {
		return nil, ErrUnknownAuthor
	}
	if g.Deleted {
		return nil, fmt.Errorf("%w: %s", ErrRevoked, rec.Author)
	}
	return ed25519.PublicKey(g.Payload), nil
}

func (r *Replica) apply(rec Record) (bool, error) {
	pub, err := r.authorKey(&rec)
	if err != nil {
		return false, err
	}
	if !rec.Verify(pub) {
		return false, ErrBadSignature
	}
	admin := rec.Kind == KindAdmin
	if admin && (len(rec.Payload) != ed25519.PublicKeySize ||
		string(KeyIDOf(rec.Payload)) != rec.ID || KeyID(rec.ID) == r.rootID) {
		return false, ErrBadAdmin
	}
	k := recKey(rec.Kind, rec.ID)
	if old, ok := r.records[k]; ok && !stampOf(&rec).wins(stampOf(&old), admin) {
		if admin && old.Deleted && !rec.Deleted {
			return false, fmt.Errorf("%w: %s cannot be granted again", ErrRevoked, rec.ID)
		}
		return false, nil
	}
	r.records[k] = rec
	r.Clock.Observe(rec.Version)
	if admin && rec.Deleted {
		for key, x := range r.records {
			if x.Author == KeyID(rec.ID) {
				delete(r.records, key)
			}
		}
	}
	return true, nil
}

// Get returns the stored record, including tombstones.
func (r *Replica) Get(kind, id string) (Record, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[recKey(kind, id)]
	return rec, ok
}

// Granted reports whether key may sign records: the root key or a key with
// a live grant.
func (r *Replica) Granted(key KeyID) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.records[recKey(KindAdmin, string(key))]
	return key == r.rootID || ok && !g.Deleted
}

// AdminKey returns the public key of a current admin: the root key, or a
// key with a live grant; nil otherwise (unknown or revoked).
func (r *Replica) AdminKey(key KeyID) ed25519.PublicKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if key == r.rootID {
		return r.root
	}
	g, ok := r.records[recKey(KindAdmin, string(key))]
	if !ok || g.Deleted || len(g.Payload) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(g.Payload)
}

// List returns live (not deleted) records of a kind, sorted by ID.
func (r *Replica) List(kind string) []Record {
	var out []Record
	for _, rec := range r.Records() {
		if rec.Kind == kind && !rec.Deleted {
			out = append(out, rec)
		}
	}
	return out
}

// Records returns every stored record, tombstones included, sorted by kind
// and ID.
func (r *Replica) Records() []Record {
	return r.Missing(nil)
}

// Digest summarizes the replica for anti-entropy sync.
func (r *Replica) Digest() Digest {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d := make(Digest, len(r.records))
	for k, rec := range r.records {
		d[k] = stampOf(&rec)
	}
	return d
}

// Missing returns the records a peer with the given digest lacks or holds
// a losing version of, sorted by kind and ID.
func (r *Replica) Missing(remote Digest) []Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []Record{}
	for k, rec := range r.records {
		if s, ok := remote[k]; !ok || stampOf(&rec).wins(s, rec.Kind == KindAdmin) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}
