// Package agentapi defines the kvn-agent HTTP+JSON API and a client for it.
//
// In M1 the API listens on 127.0.0.1 on the node only and is reached
// through an SSH port forward. Reads are unauthenticated (only local users
// and SSH-authenticated admins can reach them); every mutation is an
// admin-signed state.Record that the agent verifies.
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
	AgentVersion     string `json:"agent_version"`
	XrayVersion      string `json:"xray_version"`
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
	Info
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
}

type StatusResponse struct {
	Devices map[string]DeviceStatus `json:"devices"`
}
