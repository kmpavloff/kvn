package state

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// NodeReport is a node's signed account of what it observes (docs/M3.md,
// 4.2): its own traffic counters, health and versions. Nodes keep the
// latest report of every node (the greatest Seq) and pass it on; a report
// about node X is accepted only with X's signature, so a node can lie
// about its own traffic only.
//
// Seq is the author's clock in Unix milliseconds, strictly increasing
// (persisted; a clock that goes back gives last+1). Payload is opaque here
// except for its "usage" section (ReportCounters); it is transported and
// signed byte-exact.
type NodeReport struct {
	NodeID  string `json:"node_id"`
	Seq     int64  `json:"seq"`
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

// Report limits. They are the same on every node, so a report one node
// rejects is rejected by all and nothing bounces between them.
const (
	// MaxReportPayload bounds a report's payload.
	MaxReportPayload = 256 << 10
	// MaxReportEntries bounds the counters in one report.
	MaxReportEntries = 4096
)

func (r *NodeReport) signingBytes() []byte {
	var b bytes.Buffer
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	b.WriteString("kvn-node-report-v1")
	field([]byte(r.NodeID))
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], uint64(r.Seq))
	b.Write(s[:])
	field(r.Payload)
	return b.Bytes()
}

// Sign sets Sig with the node key.
func (r *NodeReport) Sign(priv ed25519.PrivateKey) {
	r.Sig = ed25519.Sign(priv, r.signingBytes())
}

// Verify reports whether Sig is pub's signature of the report and pub is
// the key of the report's node.
func (r *NodeReport) Verify(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && string(KeyIDOf(pub)) == r.NodeID &&
		ed25519.Verify(pub, r.signingBytes(), r.Sig)
}

// ReportUsage is one counter in a report's payload: the author's own
// traffic of one device in one period. There is no node field: every
// counter of a report belongs to its author.
type ReportUsage struct {
	Device string `json:"device"`
	Period string `json:"period"`
	Up     uint64 `json:"up"`
	Down   uint64 `json:"down"`
}

var (
	reportPeriodRe = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)
	// The device ID alphabet of model.ValidID (this package cannot import
	// model).
	reportDeviceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reportNodeRe   = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ReportCounters returns the counters a report carries, keyed under its
// author: whatever the payload says, a report about node X yields X's
// counters only. Other payload fields are ignored.
func ReportCounters(r NodeReport) (map[UsageKey]Usage, error) {
	var p struct {
		Usage []ReportUsage `json:"usage"`
	}
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		return nil, fmt.Errorf("report: payload: %w", err)
	}
	if len(p.Usage) > MaxReportEntries {
		return nil, fmt.Errorf("report: %d counters, at most %d", len(p.Usage), MaxReportEntries)
	}
	out := make(map[UsageKey]Usage, len(p.Usage))
	for _, u := range p.Usage {
		if !reportDeviceRe.MatchString(u.Device) || !reportPeriodRe.MatchString(u.Period) {
			return nil, errors.New("report: malformed counter")
		}
		k := UsageKey{Node: r.NodeID, Device: u.Device, Period: u.Period}
		cur := out[k]
		out[k] = Usage{Up: max(cur.Up, u.Up), Down: max(cur.Down, u.Down)}
	}
	return out, nil
}

// Errors of CheckReport.
var (
	ErrReportMalformed = errors.New("report: malformed")
	ErrReportSignature = errors.New("report: bad signature")
)

// CheckReport verifies a report with its node's key: shape, signature and
// counters.
func CheckReport(r NodeReport, key ed25519.PublicKey) error {
	switch {
	case !reportNodeRe.MatchString(r.NodeID), r.Seq <= 0, len(r.Payload) > MaxReportPayload,
		len(r.Sig) != ed25519.SignatureSize:
		return ErrReportMalformed
	case !r.Verify(key):
		return ErrReportSignature
	}
	_, err := ReportCounters(r)
	return err
}

// newer reports whether r supersedes cur: a greater Seq or, for the same
// Seq (only a misbehaving author signs two), the greater signature, so
// every node keeps the same one of the two.
func newer(r, cur NodeReport) bool {
	if r.Seq != cur.Seq {
		return r.Seq > cur.Seq
	}
	return bytes.Compare(r.Sig, cur.Sig) > 0
}

// ReportDigest is what a node holds of the reports: node ID -> Seq.
type ReportDigest map[string]int64

// ReportSet holds the latest report of each node. It does not verify:
// callers check reports (CheckReport) before Put.
type ReportSet struct {
	mu sync.RWMutex
	m  map[string]NodeReport
}

func NewReportSet() *ReportSet { return &ReportSet{m: map[string]NodeReport{}} }

// Get returns the held report of a node.
func (s *ReportSet) Get(node string) (NodeReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.m[node]
	return r, ok
}

// Put stores r if it supersedes the held report of its node and reports
// whether it did.
func (s *ReportSet) Put(r NodeReport) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.m[r.NodeID]; ok && !newer(r, cur) {
		return false
	}
	s.m[r.NodeID] = r
	return true
}

// Newer reports whether r would supersede the held report of its node.
func (s *ReportSet) Newer(r NodeReport) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cur, ok := s.m[r.NodeID]
	return !ok || newer(r, cur)
}

// Digest returns the Seq of every held report whose node passes keep (nil:
// all).
func (s *ReportSet) Digest(keep func(node string) bool) ReportDigest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := ReportDigest{}
	for id, r := range s.m {
		if keep == nil || keep(id) {
			out[id] = r.Seq
		}
	}
	return out
}

// Missing returns the held reports, of nodes that pass keep (nil: all),
// that d lacks or holds an older Seq of, sorted by node ID.
func (s *ReportSet) Missing(d ReportDigest, keep func(node string) bool) []NodeReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []NodeReport
	for id, r := range s.m {
		if seq, ok := d[id]; (!ok || seq < r.Seq) && (keep == nil || keep(id)) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b NodeReport) int {
		switch {
		case a.NodeID < b.NodeID:
			return -1
		case a.NodeID > b.NodeID:
			return 1
		}
		return 0
	})
	return out
}

// All returns every held report, sorted by node ID.
func (s *ReportSet) All() []NodeReport { return s.Missing(nil, nil) }

// Delete drops the held report of node and reports whether there was one.
func (s *ReportSet) Delete(node string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[node]
	delete(s.m, node)
	return ok
}
