package agent

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"

	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// The admin API inside VLESS (docs/M3.md, 7.7; wire format in package
// agentapi, adminauth.go). The listener serves the same handler as the
// loopback admin API, behind a check of the admin signature: xray routes
// the peer user to it by the admin service name, and the peer credential
// is known to every node, so the signature is the only thing that makes a
// request an admin's.

const (
	// adminNoncesPerKey bounds the replay cache entries of one admin key:
	// a command makes a handful of calls per server, an upgrade's wait
	// polls every 2 s for 2 minutes; far below it within the 10-minute
	// window.
	adminNoncesPerKey = 2048
	maxAdminNonces    = 8192
)

// AdminVLESSHandler serves the admin listener inside VLESS: the admin API
// (Handler), every request signed by a current admin key for this node.
func (a *Agent) AdminVLESSHandler() http.Handler {
	inner := a.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			writeAdminErr(w, errf(http.StatusRequestEntityTooLarge, agentapi.CodeBadRequest, "body too large or unreadable"))
			return
		}
		auth, err := agentapi.DecodeAdminAuth(r.Header.Get(agentapi.HeaderAdminAuth), agentapi.AdminMethod(r.Method, r.URL.Path))
		if err != nil {
			writeAdminErr(w, errf(http.StatusBadRequest, agentapi.CodeBadRequest, err.Error()))
			return
		}
		if e := a.authenticateAdmin(auth, body); e != nil {
			if e.code != agentapi.CodeRateLimited {
				a.opt.Log.Debug("admin request inside VLESS refused", "code", e.code, "key", auth.From)
			}
			writeAdminErr(w, e)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		inner.ServeHTTP(w, r)
	})
}

// NewAdminVLESSServer is the HTTP server for the admin listener inside
// VLESS: bounded like the other listeners reached through xray, with the
// admin API's room for record batches.
func NewAdminVLESSServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func writeAdminErr(w http.ResponseWriter, e *apiErr) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	writeJSONBody(w, map[string]string{"code": e.code, "error": e.msg})
}

var errAdminUnauthorized = errf(http.StatusUnauthorized, agentapi.CodeUnauthorized, "request not authorized")

// authenticateAdmin checks an admin request: addressed to this node,
// signed by the root key or a key with a live grant in this replica, for
// this cluster, fresh, from a node that is still a member of the cluster,
// and not replayed.
func (a *Agent) authenticateAdmin(auth *agentapi.AdminAuth, body []byte) *apiErr {
	self := a.id.NodeID()
	if auth.To != self {
		return errf(http.StatusBadRequest, agentapi.CodeWrongNode, "request is for another node")
	}
	key := a.rep.AdminKey(state.KeyID(auth.From))
	if key == nil || !auth.Verify(key, body) {
		return errAdminUnauthorized
	}
	if auth.ClusterID != a.rep.ClusterID() {
		return errf(http.StatusForbidden, agentapi.CodeWrongCluster,
			fmt.Sprintf("request is for cluster %s; this node is in cluster %s", auth.ClusterID, a.rep.ClusterID()))
	}
	now := a.opt.Now()
	if !auth.Fresh(now) {
		return errf(http.StatusUnauthorized, agentapi.CodeUnauthorized, "request time is off; check the clocks")
	}
	// A node without a live node record of its own (removed, or not yet
	// given one) serves no admin: it is not in the cluster.
	if rec, ok := a.rep.Get(model.KindNode, self); !ok || rec.Deleted {
		return errf(http.StatusForbidden, agentapi.CodeNodeRemoved, "this node is not in the cluster (removed)")
	}
	switch a.adminNonces.add("admin/"+auth.From, auth.Nonce, auth.Time, now) {
	case nonceReplay:
		return errAdminUnauthorized
	case nonceFull:
		return errf(http.StatusTooManyRequests, agentapi.CodeRateLimited, "too many requests; try later")
	}
	return nil
}
