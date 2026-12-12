package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"kvn/internal/state"
	"kvn/internal/store"
	"kvn/internal/vless"
)

const (
	metaRootKey    = "root_key"
	metaNodeKey    = "node_key"
	metaRealityKey = "reality_key"
	metaXrayStart  = "xray_start"
)

// Identity is the node's local key material. Only public parts leave the node.
type Identity struct {
	RootKey    ed25519.PublicKey
	NodeKey    ed25519.PrivateKey
	RealityKey string // X25519 private key, base64url
}

// NodeID is the KeyID of the node key; it is the ID of the node's record.
func (id *Identity) NodeID() string {
	return string(state.KeyIDOf(id.NodeKey.Public().(ed25519.PublicKey)))
}

// Public is what the node reports about itself.
type Public struct {
	NodeID           string `json:"node_id"`
	NodeKey          []byte `json:"node_key"`
	RealityPublicKey string `json:"reality_public_key"`
	ClusterID        string `json:"cluster_id"`
}

func (id *Identity) Public() (Public, error) {
	pub, err := vless.RealityPublicKey(id.RealityKey)
	if err != nil {
		return Public{}, err
	}
	return Public{
		NodeID:           id.NodeID(),
		NodeKey:          id.NodeKey.Public().(ed25519.PublicKey),
		RealityPublicKey: pub,
		ClusterID:        string(state.KeyIDOf(id.RootKey)),
	}, nil
}

// ErrOtherCluster means the node already belongs to a cluster with a
// different root key. Its state is left untouched.
var ErrOtherCluster = errors.New("agent: node already belongs to another cluster")

// ErrNotInitialized means "kvn-agent init" has not been run.
var ErrNotInitialized = errors.New("agent: node is not initialized")

// Init stores the root key and generates missing node keys. It is
// idempotent: re-running with the same root key keeps existing keys.
func Init(st *store.Store, root ed25519.PublicKey) (*Identity, error) {
	if len(root) != ed25519.PublicKeySize {
		return nil, errors.New("agent: bad root key")
	}
	cur, err := st.Meta(metaRootKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if err := st.SetMeta(metaRootKey, root); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case !bytes.Equal(cur, root):
		return nil, fmt.Errorf("%w (cluster %s)", ErrOtherCluster, state.KeyIDOf(cur))
	}
	if _, err := st.Meta(metaNodeKey); errors.Is(err, store.ErrNotFound) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := st.SetMeta(metaNodeKey, priv); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if _, err := st.Meta(metaRealityKey); errors.Is(err, store.ErrNotFound) {
		priv, _, err := vless.GenerateRealityKey()
		if err != nil {
			return nil, err
		}
		if err := st.SetMeta(metaRealityKey, []byte(priv)); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return LoadIdentity(st)
}

// LoadIdentity reads the identity stored by Init.
func LoadIdentity(st *store.Store) (*Identity, error) {
	root, err := st.Meta(metaRootKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotInitialized
	} else if err != nil {
		return nil, err
	}
	nk, err := st.Meta(metaNodeKey)
	if err != nil {
		return nil, fmt.Errorf("agent: node key: %w", err)
	}
	rk, err := st.Meta(metaRealityKey)
	if err != nil {
		return nil, fmt.Errorf("agent: reality key: %w", err)
	}
	if len(root) != ed25519.PublicKeySize || len(nk) != ed25519.PrivateKeySize {
		return nil, errors.New("agent: corrupt identity")
	}
	return &Identity{RootKey: root, NodeKey: nk, RealityKey: string(rk)}, nil
}
