package agent

import (
	"encoding/json"
	"net/http"
	"sort"

	"kvn/internal/agentapi"
	"kvn/internal/state"
)

const maxBody = 8 << 20

// Handler serves the agent API (see package agentapi).
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, r *http.Request) {
		info, err := a.Info()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, info)
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		info, err := a.Info()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		h := readHealth()
		h.Info = info
		h.XrayRunning, h.XrayUsers, h.LastPoll, h.LastError = a.runtimeStatus()
		if ps := a.PeerStatus(); len(ps) > 0 {
			h.Peers = ps
		}
		writeJSON(w, h)
	})
	mux.HandleFunc("POST /v1/records", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.ApplyRequest
		if !readJSON(w, r, &req) {
			return
		}
		writeJSON(w, a.Apply(req.Records))
	})
	mux.HandleFunc("POST /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.SyncRequest
		if !readJSON(w, r, &req) {
			return
		}
		missing := a.rep.Missing(req.Digest)
		if missing == nil {
			missing = []state.Record{}
		}
		writeJSON(w, agentapi.SyncResponse{Missing: missing, Digest: a.rep.Digest()})
	})
	mux.HandleFunc("GET /v1/usage", func(w http.ResponseWriter, r *http.Request) {
		snap := a.usage.Snapshot()
		resp := agentapi.UsageResponse{Entries: make([]agentapi.UsageEntry, 0, len(snap))}
		for k, u := range snap {
			resp.Entries = append(resp.Entries, agentapi.UsageEntry{UsageKey: k, Usage: u})
		}
		sort.Slice(resp.Entries, func(i, j int) bool {
			x, y := resp.Entries[i], resp.Entries[j]
			if x.Period != y.Period {
				return x.Period < y.Period
			}
			if x.Device != y.Device {
				return x.Device < y.Device
			}
			return x.Node < y.Node
		})
		writeJSON(w, resp)
	})
	mux.HandleFunc("GET /v1/reports", func(w http.ResponseWriter, r *http.Request) {
		resp := agentapi.ReportsResponse{Reports: a.reports.Missing(nil, a.exchangeable)}
		if resp.Reports == nil {
			resp.Reports = []state.NodeReport{}
		}
		writeJSON(w, resp)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.Status())
	})
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	writeJSONBody(w, v)
}

func writeJSONBody(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
