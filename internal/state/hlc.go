// Package state implements the replicated cluster state of kvn:
// admin-signed configuration records merged last-writer-wins, and
// grow-only traffic counters. See docs/ARCHITECTURE.md, section 4.
package state

import (
	"sync"
	"time"
)

// HLC is a hybrid logical clock timestamp: wall-clock milliseconds plus a
// counter that orders events within the same millisecond or across skewed clocks.
type HLC struct {
	Wall    int64  `json:"w"`
	Counter uint32 `json:"c"`
}

// Compare returns -1, 0 or 1.
func (a HLC) Compare(b HLC) int {
	switch {
	case a.Wall != b.Wall:
		if a.Wall < b.Wall {
			return -1
		}
		return 1
	case a.Counter != b.Counter:
		if a.Counter < b.Counter {
			return -1
		}
		return 1
	}
	return 0
}

// Clock issues strictly increasing HLC timestamps.
type Clock struct {
	mu   sync.Mutex
	last HLC
	now  func() time.Time
}

func NewClock() *Clock { return &Clock{now: time.Now} }

// Now returns a timestamp greater than every timestamp issued or observed so far.
func (c *Clock) Now() HLC {
	c.mu.Lock()
	defer c.mu.Unlock()
	wall := c.now().UnixMilli()
	if wall > c.last.Wall {
		c.last = HLC{Wall: wall}
	} else {
		c.last.Counter++
	}
	return c.last
}

// Observe advances the clock past a timestamp seen on a remote record.
func (c *Clock) Observe(remote HLC) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if remote.Compare(c.last) > 0 {
		c.last = remote
	}
}
