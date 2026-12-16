package state

import "sync"

// UsageKey identifies one traffic counter. Only the node named in Node
// increments it; other nodes hold a replicated copy.
type UsageKey struct {
	Node   string `json:"node"`
	Device string `json:"device"`
	Period string `json:"period"` // e.g. "2026-12"
}

type Usage struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// UsageSet is a grow-only counter set: merging takes the per-key maximum,
// so replicas converge regardless of the order or repetition of merges.
type UsageSet struct {
	mu sync.RWMutex
	m  map[UsageKey]Usage
}

func NewUsageSet() *UsageSet { return &UsageSet{m: map[UsageKey]Usage{}} }

// Add increments a counter owned by this node.
func (s *UsageSet) Add(k UsageKey, up, down uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.m[k]
	u.Up += up
	u.Down += down
	s.m[k] = u
}

// Merge folds in a counter value received from a peer. It returns the
// merged value and whether it changed.
func (s *UsageSet) Merge(k UsageKey, u Usage) (Usage, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.m[k]
	cur := Usage{Up: max(old.Up, u.Up), Down: max(old.Down, u.Down)}
	s.m[k] = cur
	return cur, !ok || cur != old
}

// Total sums a device's usage across all nodes for a period.
func (s *UsageSet) Total(device, period string) Usage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var t Usage
	for k, u := range s.m {
		if k.Device == device && k.Period == period {
			t.Up += u.Up
			t.Down += u.Down
		}
	}
	return t
}

// Snapshot copies all counters, for sending to a peer.
func (s *UsageSet) Snapshot() map[UsageKey]Usage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[UsageKey]Usage, len(s.m))
	for k, u := range s.m {
		out[k] = u
	}
	return out
}

// DropNode removes every counter of node and reports whether there was
// any (a node removed as compromised: what it signed no longer counts).
func (s *UsageSet) DropNode(node string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for k := range s.m {
		if k.Node == node {
			delete(s.m, k)
			found = true
		}
	}
	return found
}

// HasNode reports whether any counter of node is held.
func (s *UsageSet) HasNode(node string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k := range s.m {
		if k.Node == node {
			return true
		}
	}
	return false
}
