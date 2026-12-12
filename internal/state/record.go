package state

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// KeyID identifies an Ed25519 public key: hex of the first 8 bytes of its SHA-256.
type KeyID string

func KeyIDOf(pub ed25519.PublicKey) KeyID {
	sum := sha256.Sum256(pub)
	return KeyID(hex.EncodeToString(sum[:8]))
}

// KindAdmin is the record kind that delegates admin rights to a key.
// Its ID is the KeyID of the delegated key and its payload is the raw public key.
// A deleted admin record (revocation) keeps the payload, so records the admin
// signed before revocation stay verifiable.
//
// A vouched admin record (root recovery, see Voucher) is signed by a key
// that is not an admin; its payload is the raw public key followed by the
// JSON of the admin-signed record that certifies the signing key.
const KindAdmin = "admin"

// Record is one configuration entity version, signed by an admin.
// Payload is opaque to this package and is transported byte-exact.
type Record struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version HLC    `json:"ver"`
	Author  KeyID  `json:"author"`
	Deleted bool   `json:"deleted,omitempty"`
	Payload []byte `json:"payload,omitempty"`
	Sig     []byte `json:"sig"`
}

func (r *Record) signingBytes() []byte {
	var b bytes.Buffer
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	b.WriteString("kvn-record-v1")
	field([]byte(r.Kind))
	field([]byte(r.ID))
	var v [12]byte
	binary.BigEndian.PutUint64(v[:8], uint64(r.Version.Wall))
	binary.BigEndian.PutUint32(v[8:], r.Version.Counter)
	b.Write(v[:])
	field([]byte(r.Author))
	if r.Deleted {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
	field(r.Payload)
	return b.Bytes()
}

// Sign sets Author and Sig from the given private key.
func (r *Record) Sign(priv ed25519.PrivateKey) {
	r.Author = KeyIDOf(priv.Public().(ed25519.PublicKey))
	r.Sig = ed25519.Sign(priv, r.signingBytes())
}

// Verify reports whether Sig is a valid signature by pub, and pub matches Author.
func (r *Record) Verify(pub ed25519.PublicKey) bool {
	return KeyIDOf(pub) == r.Author && ed25519.Verify(pub, r.signingBytes(), r.Sig)
}

// newerThan is the total order used for last-writer-wins.
func (r *Record) newerThan(o *Record) bool {
	if c := r.Version.Compare(o.Version); c != 0 {
		return c > 0
	}
	if r.Author != o.Author {
		return r.Author > o.Author
	}
	return bytes.Compare(r.Sig, o.Sig) > 0
}
