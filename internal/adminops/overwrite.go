package adminops

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"time"

	"kvn/internal/adminlink"
	"kvn/internal/model"
	"kvn/internal/state"
)

// The overwrite note (docs/ADMINS.md, 6): two admins changing the same
// entity at once each get one whole version (last writer wins), and the
// other change is lost without a word. So when a sync replaces a record
// this home signed in the last OverwriteWindow with another admin's
// version, the command says so: a log line, and, for the app, Overwritten
// on the Reporter if it implements OverwriteReporter.

// OverwriteWindow is how recent a change of this home must be for its
// overwrite to be noted.
const OverwriteWindow = 10 * time.Minute

// Overwrite is a change of this home replaced by another admin's.
type Overwrite struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	// Name of the entity, if known.
	Name string `json:"name,omitempty"`
	// Deleted: the other admin deleted it.
	Deleted bool `json:"deleted"`
	// By is the other admin's key ID, ByName its name (admin_info).
	By     string `json:"by"`
	ByName string `json:"by_name,omitempty"`
}

// OverwriteReporter, if the context's Reporter implements it, hears of
// each overwrite.
type OverwriteReporter interface {
	Overwritten(o Overwrite)
}

// noted kinds: the entities people change (not the service records).
var overwriteKinds = map[string]string{model.KindClient: "client", model.KindPolicy: "limits of", model.KindDevice: "device",
	model.KindNode: "server", model.KindCluster: "network settings"}

// recentlyMine returns the records of this home signed in the window that
// incoming would replace with a version of another author.
func (c *cluster) recentlyMine(incoming []state.Record) map[string]state.Record {
	me := state.KeyIDOf(c.priv.Public().(ed25519.PublicKey))
	cutoff := time.Now().Add(-OverwriteWindow).UnixMilli()
	out := map[string]state.Record{}
	for _, r := range incoming {
		if _, ok := overwriteKinds[r.Kind]; !ok || r.Author == me {
			continue
		}
		if cur, ok := c.rep.Get(r.Kind, r.ID); ok && cur.Author == me && cur.Version.Wall >= cutoff {
			out[r.Kind+"/"+r.ID] = cur
		}
	}
	return out
}

// noteOverwrites reports the records of mine (from recentlyMine) that
// another admin's version replaced.
func (c *cluster) noteOverwrites(mine map[string]state.Record) {
	if len(mine) == 0 {
		return
	}
	v, _ := model.NewView(c.rep)
	infos := adminInfos(c.rep)
	or, _ := reporter(c.ctx).(OverwriteReporter)
	for _, was := range mine {
		now, ok := c.rep.Get(was.Kind, was.ID)
		if !ok || now.Author == was.Author || bytes.Equal(now.Sig, was.Sig) {
			continue
		}
		o := Overwrite{Kind: was.Kind, ID: was.ID, Deleted: now.Deleted, By: string(now.Author), Name: entityName(v, was)}
		if d := infos[string(now.Author)]; d != nil {
			o.ByName = d.Name
		}
		who := "admin " + adminlink.Fingerprint(o.By)
		if o.ByName != "" {
			who = fmt.Sprintf("admin %q", o.ByName)
		}
		what := overwriteKinds[o.Kind]
		if o.Name != "" {
			what += " " + o.Name
		} else if o.Kind != model.KindCluster {
			what += " " + o.ID
		}
		verb := "changed"
		if o.Deleted {
			verb = "removed"
		}
		c.logf("warning: %s was %s by %s after your change", what, verb, who)
		if or != nil {
			or.Overwritten(o)
		}
	}
}

// entityName names the entity of rec from the view (before or after).
func entityName(v *model.View, rec state.Record) string {
	switch rec.Kind {
	case model.KindClient:
		if c := v.Clients[rec.ID]; c != nil {
			return c.Name
		}
	case model.KindPolicy:
		if p := v.Policies[rec.ID]; p != nil {
			return p.Name
		}
	case model.KindDevice:
		if d := v.Devices[rec.ID]; d != nil {
			return d.Name
		}
	case model.KindNode:
		if n := v.Nodes[rec.ID]; n != nil {
			return n.Name
		}
		if t := v.RemovedNodes[rec.ID]; t != nil {
			return t.Name
		}
	}
	// The name in this home's own version.
	if !rec.Deleted {
		if x, err := model.Decode(rec); err == nil {
			switch e := x.(type) {
			case *model.Client:
				return e.Name
			case *model.Policy:
				return e.Name
			case *model.Device:
				return e.Name
			case *model.Node:
				return e.Name
			}
		}
	}
	return ""
}
