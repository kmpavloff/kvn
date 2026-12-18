package kvncore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kvn/core/internal/callapi"
	"kvn/internal/admin"
	"kvn/internal/adminops"
)

// The methods over the list of managed networks (issue #17, part 3):
// cluster.list, cluster.use, and the ways a network is added (create,
// join as an admin device, recover) or dropped (leave, cancel a join).
//
// The busy rule: cluster.use, cluster.create, admin.join and admin.leave
// (and the start of cluster.recover and cluster.takeover) answer busy
// while server.add, server.upgrade, cluster.recover or cluster.takeover
// runs on any network. admin.join_wait is not counted (it writes only its
// own network's home), and admin.join_cancel always works (it only drops
// a pending join, never a slot an operation uses).

// adminFor returns network id's Admin (no check that it is listed).
func (n *networks) adminFor(id string) *adminops.Admin {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.adminLocked(id)
}

// hasData: network id's slot holds something (its home or a takeover in
// progress), whether or not an operation reserved it.
func (n *networks) hasData(id string) bool {
	return !dirEmpty(n.dir(id)) || isDir(n.dir(id)+".takeover")
}

// recoveringHome: a root recovery into this home started and did not
// finish (the home is not made yet; cluster.recover continues it).
func recoveringHome(h *admin.Home) bool {
	if h.Initialized() {
		return false
	}
	var st struct {
		OldClusterID string `json:"old_cluster_id"`
	}
	return fileExists(filepath.Join(h.Dir, "recovery.key")) || (h.RecoveryState(&st) == nil && st.OldClusterID != "")
}

// networksChanged tells the UI that the list of managed networks, the
// active one or what the list says about one changed
// (cluster.list_changed).
func (c *Core) networksChanged() {
	ids := []string{}
	l, active, err := c.nets.list()
	if err == nil {
		for _, e := range l {
			ids = append(ids, e.ID)
		}
	}
	c.d.Emit("cluster.list_changed", map[string]any{"active": active, "ids": ids})
}

func (c *Core) networkList() (any, error) {
	l, active, err := c.nets.list()
	if err != nil {
		return nil, err
	}
	return map[string]any{"networks": l, "active": active}, nil
}

// settle makes network id active after an operation added it, if it
// holds something now (a recovery that stopped half way is an entry to
// continue), and tells the UI.
func (c *Core) settle(id string) {
	if c.nets.hasData(id) {
		c.nets.use(id)
	}
	c.networksChanged()
}

func (c *Core) registerNetworks() {
	d := c.d

	d.Register("cluster.list", method(c, func(ctx context.Context, _ *empty) (any, error) { return c.networkList() }))

	d.Register("cluster.use", listMethod(c, func(ctx context.Context, r *networkReq, tags map[string]string) (any, error) {
		if err := required("id", r.ID); err != nil {
			return nil, err
		}
		a, err := c.nets.get(r.ID)
		if err != nil {
			return nil, err
		}
		setTags(tags, r.ID, a)
		if err := c.nets.checkQuiet(); err != nil {
			return nil, err
		}
		changed, err := c.nets.use(r.ID)
		if err != nil {
			return nil, err
		}
		if changed {
			c.networksChanged()
		}
		return c.networkList()
	}))

	d.Register("cluster.create", listMethod(c, func(ctx context.Context, r *clusterCreateReq, tags map[string]string) (any, error) {
		if err := required("name", r.Name); err != nil {
			return nil, err
		}
		if err := c.nets.checkQuiet(); err != nil {
			return nil, err
		}
		id, err := c.nets.slot(false)
		if err != nil {
			return nil, err
		}
		a := c.nets.adminFor(id)
		setTags(tags, id, nil)
		info, err := a.CreateCluster(ctx, strings.TrimSpace(r.Name))
		if err != nil {
			return nil, err
		}
		setTags(tags, id, a)
		if _, err := c.nets.use(id); err != nil {
			return nil, err
		}
		c.networksChanged()
		return info, nil
	}))

	d.Register("cluster.recover", adminLongMethod(c, func(r *recoverReq) string { return r.OperationID },
		func(r *recoverReq) (*netOp, error) {
			if err := r.validate(); err != nil {
				return nil, err
			}
			c.nets.listMu.Lock()
			defer c.nets.listMu.Unlock()
			if err := c.nets.checkQuiet(); err != nil {
				return nil, err
			}
			id, a, err := c.nets.active()
			if err != nil {
				return nil, err
			}
			// Into the active network's slot: when it is vacant, when a
			// recovery into it did not finish, when it can take more servers
			// of its own earlier recovery (unless add), or when its data
			// cannot be read (set aside first, below). Else next to it.
			here := !c.nets.hasData(id)
			if !here && !r.Add {
				here = recoveringHome(a.Home) || a.RecoveryContinues() || errors.Is(a.Home.Check(), admin.ErrCorrupt)
			}
			op := &netOp{id: id, a: a, key: "cluster.recover"}
			reserved := false
			if !here {
				if op.id, err = c.nets.slot(true); err != nil {
					return nil, err
				}
				op.a, reserved = c.nets.adminFor(op.id), true
			}
			c.nets.startBound()
			slot := op.id
			op.done = func() {
				c.nets.endBound()
				if reserved {
					c.nets.release(slot)
				}
			}
			return op, nil
		},
		func(ctx context.Context, op *netOp, r *recoverReq) (any, error) {
			req, err := r.request()
			if err != nil {
				return nil, err
			}
			// A home that cannot be read is no cluster to keep: recovery
			// sets it aside and starts a new one in its place.
			aside := op.a.Home.Dir + ".damaged-" + time.Now().UTC().Format("20060102T150405Z")
			if _, err := op.a.SetAsideDamagedHome(ctx, aside); err != nil {
				return nil, err
			}
			res, err := op.a.Recover(ctx, req)
			c.settle(op.id)
			return res, err
		}))

	d.Register("cluster.takeover", adminLongMethod(c, func(r *takeoverReq) string { return r.OperationID },
		func(r *takeoverReq) (*netOp, error) {
			c.nets.listMu.Lock()
			defer c.nets.listMu.Unlock()
			if err := c.nets.checkQuiet(); err != nil {
				return nil, err
			}
			op, err := c.activeOpLocked(true)
			if err != nil {
				return nil, err
			}
			if err := op.a.CheckTakeover(); err != nil {
				return op.fail(err)
			}
			// The same key as cluster.recover: one at a time.
			op.key = "cluster.recover"
			return op, nil
		},
		func(ctx context.Context, op *netOp, r *takeoverReq) (any, error) {
			// The network's home is swapped inside its own slot:
			// admins/<id> is set aside as admins/<id>.previous-<time> and
			// admins/<id>.takeover takes its place (adminops.Takeover).
			aside := op.a.Home.Dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
			res, err := op.a.Takeover(ctx, aside)
			c.networksChanged()
			return res, err
		}))

	d.Register("admin.join", listMethod(c, func(ctx context.Context, r *adminJoinReq, tags map[string]string) (any, error) {
		if err := required("link", r.Link); err != nil {
			return nil, err
		}
		inv, err := adminops.InspectAdminInvite(r.Link)
		if err != nil {
			return nil, err
		}
		if err := c.nets.checkQuiet(); err != nil {
			return nil, err
		}
		// The network of the invite: refused if this device manages it
		// already; a join of it that waits is that join (the same request
		// again, or busy for another invite).
		x, err := c.nets.index()
		if err != nil {
			return nil, err
		}
		target := ""
		for _, e := range x.Networks {
			a := c.nets.adminFor(e.ID)
			switch {
			case a.Home.Initialized():
				if cfg, err := a.Home.Config(); err == nil && cfg.ClusterID == inv.ClusterID {
					return nil, callapi.Errorf(adminops.CodeAlreadyInitialized, "this device already manages the network %q", cfg.ClusterName)
				}
			case a.Home.JoinPending():
				if st, err := a.ClusterState(ctx); err == nil && st.Join != nil && st.Join.ClusterID == inv.ClusterID {
					target = e.ID
				}
			}
		}
		if target == "" {
			if target, err = c.nets.slot(false); err != nil {
				return nil, err
			}
		}
		a := c.nets.adminFor(target)
		setTags(tags, target, nil)
		tags["cluster_id"] = inv.ClusterID
		res, err := a.AdminJoin(ctx, adminops.JoinRequest{Link: r.Link, Name: strings.TrimSpace(r.Name), SSH: r.SSH})
		if err != nil {
			return nil, err
		}
		if _, err := c.nets.use(target); err != nil {
			return nil, err
		}
		c.networksChanged()
		return res, nil
	}))

	d.Register("admin.join_wait", adminLongMethod(c, func(r *adminJoinWaitReq) string { return r.OperationID },
		func(r *adminJoinWaitReq) (*netOp, error) {
			op := &netOp{id: r.ID}
			var err error
			if r.ID == "" {
				op, err = c.activeOp(false)
			} else {
				op.a, err = c.nets.get(r.ID)
			}
			if err != nil {
				return nil, err
			}
			if op.a.Home.Initialized() {
				return nil, callapi.Errorf(adminops.CodeAlreadyInitialized, "this app already manages this network")
			}
			if !op.a.Home.JoinPending() {
				return nil, callapi.Errorf(adminops.CodeNotFound, "this app is not joining a network: admin.join first")
			}
			// One wait per network; it is not counted by the busy rule: it
			// writes only its own network's home.
			op.key = "admin.join_wait:" + op.id
			return op, nil
		},
		func(ctx context.Context, op *netOp, r *adminJoinWaitReq) (any, error) {
			res, err := op.a.AdminJoinWait(ctx)
			c.networksChanged()
			return res, err
		}))

	d.Register("admin.join_cancel", listMethod(c, func(ctx context.Context, r *networkReq, tags map[string]string) (any, error) {
		id, a, err := c.pick(r.ID)
		if err != nil {
			return nil, err
		}
		setTags(tags, id, a)
		if err := a.AdminJoinCancel(ctx); err != nil {
			return nil, err
		}
		// The slot is empty again: it leaves the list (a running
		// admin.join_wait ends at its next round).
		if _, err := c.nets.remove(id); err != nil {
			return nil, err
		}
		c.networksChanged()
		return map[string]any{"cancelled": true}, nil
	}))

	d.Register("admin.leave", listMethod(c, func(ctx context.Context, r *adminLeaveReq, tags map[string]string) (any, error) {
		if err := c.nets.checkQuiet(); err != nil {
			return nil, err
		}
		id, a, err := c.nets.active()
		if err != nil {
			return nil, err
		}
		setTags(tags, id, a)
		// Set aside next to the network's slot: admins/<id> becomes
		// admins/<id>.previous-<time>; nothing is deleted.
		aside := a.Home.Dir + ".previous-" + time.Now().UTC().Format("20060102T150405Z")
		if recoveringHome(a.Home) {
			// A recovery that did not finish: dropped only with force (its
			// new key may be on servers already).
			if !r.Force {
				return nil, callapi.Errorf(adminops.CodeBadRequest, "a recovery into this network did not finish: some servers may be on its new key already; continue it, or force dropping it")
			}
			if err := os.Rename(a.Home.Dir, aside); err != nil {
				return nil, err
			}
		} else if err := a.AdminLeave(ctx, aside, r.Force); err != nil {
			return nil, err
		}
		if _, err := c.nets.remove(id); err != nil {
			return nil, err
		}
		c.networksChanged()
		rel, err := filepath.Rel(c.cfg.BaseDir, aside)
		if err != nil {
			rel = filepath.Base(aside)
		}
		return map[string]any{"aside": filepath.ToSlash(rel)}, nil
	}))
}

// pick resolves a request's network: id, or the active one if empty.
func (c *Core) pick(id string) (string, *adminops.Admin, error) {
	if id == "" {
		return c.nets.active()
	}
	a, err := c.nets.get(id)
	return id, a, err
}
