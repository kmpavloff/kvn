// Package agentapi defines the kvn-agent admin HTTP+JSON API and a client
// for it. (The client API apps call through the tunnel is package
// clientapi; it is served on other listeners.)
//
// In M1 the API listens on 127.0.0.1 on the node only and is reached
// through an SSH port forward. Reads are unauthenticated (only local users
// and SSH-authenticated admins can reach them); every mutation is an
// admin-signed state.Record that the agent verifies. Since M3.6 the same
// API is also served inside VLESS, every request signed by an admin key
// (adminauth.go).
package agentapi

import (
	"time"

	"kvn/internal/state"
)

// DefaultAddr is the agent's default listen address on the node.
const DefaultAddr = "127.0.0.1:7070"

// Info identifies the node and its software.
type Info struct {
	NodeID           string `json:"node_id"`
	NodeKey          []byte `json:"node_key"`
	RealityPublicKey string `json:"reality_public_key"`
	ClusterID        string `json:"cluster_id"`
	RootKey          []byte `json:"root_key,omitempty"`
	AgentVersion     string `json:"agent_version"`
	XrayVersion      string `json:"xray_version"`
	// Features the agent supports beyond M2.2 (absent from older agents).
	Features []string `json:"features,omitempty"`
}

// FeatureReenroll: the agent lets a reset device enroll again with its new
// invite, replacing the earlier installation (docs/M2.md, 3.3).
const FeatureReenroll = "reenroll"

// FeaturePeers: the agent exchanges records with its neighbours
// (docs/M3.md, 3).
const FeaturePeers = "peers"

// FeatureEnrollObs: the agent replicates enrollments as node-signed
// observations (docs/M3.md, 5.2): an app enrolled through any node works
// with every node, and the agent's device status reports enrollments seen
// by every node it exchanges with.
const FeatureEnrollObs = "enroll_obs"

// FeatureNodeRemoval: the agent reads node tombstones (M3.5, docs/M3.md
// 7.3): a removed node's reports and enrollment observations stay
// verifiable by the key in its tombstone, a compromised node's are
// dropped, and a removed node that calls in is told it was removed.
const FeatureNodeRemoval = "node_removal"

// FeatureRouting: the agent hands the network's routing rules (the
// routing record, docs/M5.md 4) to devices with their profile. Older
// agents store and forward the record but do not hand it out.
const FeatureRouting = "routing"

// Has reports whether the agent announces feature f.
func (i *Info) Has(f string) bool {
	for _, x := range i.Features {
		if x == f {
			return true
		}
	}
	return false
}

// Health is a snapshot of node resources.
type Health struct {
	Time        time.Time `json:"time"`
	CPUPercent  float64   `json:"cpu_percent"`
	MemTotal    uint64    `json:"mem_total"`
	MemUsed     uint64    `json:"mem_used"`
	DiskTotal   uint64    `json:"disk_total"`
	DiskUsed    uint64    `json:"disk_used"`
	UptimeSec   uint64    `json:"uptime_sec"`
	Load1       float64   `json:"load1"`
	XrayRunning bool      `json:"xray_running"`
	XrayUsers   int       `json:"xray_users"`
	LastPoll    time.Time `json:"last_poll,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	// Peers is the node's exchange with each neighbour (absent from older
	// agents and while the cluster has no peering record).
	Peers []PeerStatus `json:"peers,omitempty"`
	// Via is set by the admin, never by an agent: the server could not be
	// reached and this is its latest report, held by a reachable neighbour
	// (docs/M3.md, 7.4).
	Via *Via `json:"via,omitempty"`
	Info
}

// Via says where the health of a server the admin cannot reach comes from:
// the node report held by the reachable neighbour NodeID.
type Via struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	// ReportTime is when the server made the report (its clock); AgeSec
	// how long before the admin read it.
	ReportTime time.Time `json:"report_time"`
	AgeSec     int64     `json:"age_sec"`
}

// ReportPayload is the content of a node report (state.NodeReport,
// docs/M3.md 4.2): the node's own counters for the current and the
// previous month, its health, versions and features, and its exchange with
// its neighbours. Decoded leniently: later versions may add fields.
type ReportPayload struct {
	// Time is the node's clock when it made the report.
	Time         time.Time           `json:"time"`
	Usage        []state.ReportUsage `json:"usage"`
	Health       ReportHealth        `json:"health"`
	AgentVersion string              `json:"agent_version"`
	XrayVersion  string              `json:"xray_version"`
	Features     []string            `json:"features,omitempty"`
	Peers        []PeerStatus        `json:"peers,omitempty"`
}

// ReportHealth is the health part of a node report (the fields of Health
// a node measures itself).
type ReportHealth struct {
	CPUPercent  float64   `json:"cpu_percent"`
	MemTotal    uint64    `json:"mem_total"`
	MemUsed     uint64    `json:"mem_used"`
	DiskTotal   uint64    `json:"disk_total"`
	DiskUsed    uint64    `json:"disk_used"`
	UptimeSec   uint64    `json:"uptime_sec"`
	Load1       float64   `json:"load1"`
	XrayRunning bool      `json:"xray_running"`
	XrayUsers   int       `json:"xray_users"`
	LastPoll    time.Time `json:"last_poll,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

// ReportsResponse lists the node reports an agent holds and passes on (of
// its own node and of every live node of its replica), unverified: the
// reader checks each with the node key from the node's record.
type ReportsResponse struct {
	Reports []state.NodeReport `json:"reports"`
}

// PeerStatus is a node's view of its exchange with one neighbour: rounds
// it ran itself.
type PeerStatus struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	// LastSync is the end of the last successful round (zero: none since
	// the agent started).
	LastSync time.Time `json:"last_sync,omitzero"`
	// InSync: the last round succeeded and left both nodes with the same
	// records (nothing rejected or left over either way).
	InSync bool `json:"in_sync"`
	// Error is why the last round failed ("" if it succeeded); it starts
	// with the neighbour's error code when the neighbour answered, e.g.
	// "wrong_cluster: ..." for a neighbour on another root key.
	Error string `json:"error,omitempty"`
}

// ApplyRequest carries signed records to apply.
type ApplyRequest struct {
	Records []state.Record `json:"records"`
}

// Rejection explains why one record was not applied.
type Rejection struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Error string `json:"error"`
}

type ApplyResponse struct {
	Applied  int         `json:"applied"`
	Rejected []Rejection `json:"rejected,omitempty"`
}

// SyncRequest asks for the records the caller lacks, given its digest.
type SyncRequest struct {
	Digest state.Digest `json:"digest"`
}

// SyncResponse returns the missing records and the node's own digest so
// the caller can push what the node lacks.
type SyncResponse struct {
	Missing []state.Record `json:"missing"`
	Digest  state.Digest   `json:"digest"`
}

// UsageEntry is one traffic counter.
type UsageEntry struct {
	state.UsageKey
	state.Usage
}

type UsageResponse struct {
	Entries []UsageEntry `json:"entries"`
}

// DeviceStatus is the agent's current verdict for a device.
type DeviceStatus struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	Loaded  bool   `json:"loaded"` // present in xray right now
	// EnrolledAt is when an app enrolled as this device with its current
	// invite: the enrollment in force, computed from the observations of
	// every node this one exchanges with (agents before M3.3: its own
	// observation only); nil: none known.
	EnrolledAt *time.Time `json:"enrolled_at,omitempty"`
	// EnrollConflict: another app enrolled with the same invite too (the
	// link was used twice, on nodes that had not heard of each other yet;
	// a sign of a leaked link). Absent from agents before M3.3.
	EnrollConflict bool `json:"enroll_conflict,omitempty"`
}

type StatusResponse struct {
	Devices map[string]DeviceStatus `json:"devices"`
}

// Public is what a node reports about itself ("kvn-agent init" and
// "kvn-agent identity" print it as JSON).
type Public struct {
	NodeID           string `json:"node_id"`
	NodeKey          []byte `json:"node_key"`
	RealityPublicKey string `json:"reality_public_key"`
	ClusterID        string `json:"cluster_id"`
	RootKey          []byte `json:"root_key"`
}

// RerootRequest is what "kvn-agent reroot" reads on stdin: a new cluster
// root key and the node's records re-signed with it.
type RerootRequest struct {
	RootKey []byte         `json:"root_key"`
	Records []state.Record `json:"records"`
}

// Rerooted is what "kvn-agent reroot" reports.
type Rerooted struct {
	OldClusterID string `json:"old_cluster_id"`
	ClusterID    string `json:"cluster_id"`
	NodeID       string `json:"node_id"`
	Backup       string `json:"backup"`
	Records      int    `json:"records"`
}
