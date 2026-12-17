package adminops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kvn/internal/admin"
	"kvn/internal/adminlink"
	"kvn/internal/agentapi"
	"kvn/internal/model"
	"kvn/internal/state"
)

// Second admin devices, the new device's side (docs/ADMINS.md, 3.5): it
// opens the admin invite, makes its own admin key (pending: join.key, with
// the invite in join.json; the home is not initialized yet) and shows the
// request. Then it waits (AdminJoinWait): every few seconds it asks the
// nodes of the invite inside VLESS, with its own key, for /v1/info; they
// refuse it until the grant reaches them. Once one answers, it takes every
// record from that node (/v1/sync with an empty digest), checks them with
// the invite's root key, requires its own live grant among them, makes the
// home and syncs with every node of the records.

const (
	// DefaultJoinPollInterval is how often a pending join asks the nodes.
	DefaultJoinPollInterval = 3 * time.Second
)

// joinGrace: a join waits this long past the invite's expiry. The main
// device grants only before it, but the grant may reach the nodes a little
// later (its next command, or the exchange between nodes). Tests change it.
var joinGrace = 10 * time.Minute

// Join states reported to a JoinReporter.
const (
	JoinWaiting     = "waiting"     // the nodes answer; the grant has not reached them
	JoinUnreachable = "unreachable" // no node of the invite answers
	JoinGranted     = "granted"     // a node accepted this device's key
	JoinSyncing     = "syncing"     // taking the records
)

// JoinReporter, if the context's Reporter implements it, is told how a
// pending join goes (AdminJoinWait): state is one of Join*, node the ID of
// the node it is about ("" for all).
type JoinReporter interface {
	JoinProgress(state, node string)
}

// joinState is join.json. The link holds the pairing secret; it is never
// logged.
type joinState struct {
	Link     string `json:"link"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	// SSH: the device asks for server login (its own SSH key is pending
	// with the join).
	SSH       bool      `json:"ssh,omitempty"`
	StartedAt time.Time `json:"started_at"`
}

// JoinInfo is a pending join: the request to show the main device and the
// fingerprint to compare.
type JoinInfo struct {
	ClusterID   string    `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	Name        string    `json:"name"`
	Platform    string    `json:"platform"`
	Request     string    `json:"request"`
	KeyID       string    `json:"key_id"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
	SSH         bool      `json:"ssh"`
}

// LinkInfo is what an admin invite says, for showing before joining.
type LinkInfo struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	// Name is the device name the main device suggests ("": none).
	Name      string     `json:"name"`
	ExpiresAt time.Time  `json:"expires_at"`
	Expired   bool       `json:"expired"`
	SSH       bool       `json:"ssh"`
	Nodes     []LinkNode `json:"nodes"`
}

// LinkNode is a server of an admin invite.
type LinkNode struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	SNI     string `json:"sni"`
}

func parseAdminInvite(link string) (*adminlink.Invite, error) {
	inv, err := adminlink.ParseInvite(link)
	if err != nil {
		return nil, errorf(CodePairingInvalid, "not a valid admin invite: %v", err)
	}
	return inv, nil
}

// InspectAdminInvite reads an admin invite (no network, no home).
func InspectAdminInvite(link string) (*LinkInfo, error) {
	inv, err := parseAdminInvite(link)
	if err != nil {
		return nil, err
	}
	out := &LinkInfo{ClusterID: inv.ClusterID(), ClusterName: inv.ClusterName, Name: inv.DeviceName, ExpiresAt: inv.ExpiresAt,
		Expired: !time.Now().Before(inv.ExpiresAt), SSH: inv.SSH, Nodes: []LinkNode{}}
	for _, n := range inv.Nodes {
		out.Nodes = append(out.Nodes, LinkNode{Address: n.Address, Port: n.Port, SNI: n.SNI})
	}
	return out, nil
}

// JoinRequest starts joining a network as a second admin.
type JoinRequest struct {
	Link string
	// Name of this device (default: the invite's suggestion).
	Name string
	// SSH asks for server login (a co-owner: the device makes its own SSH
	// key and sends it in the request). nil: as the invite offers; it can
	// only be turned off (a helper), not asked for when the invite does not
	// offer it.
	SSH *bool
}

func (a *Admin) platform() string {
	if adminlink.ValidPlatform(a.Platform) {
		return a.Platform
	}
	return adminlink.PlatformCLI
}

var errJoinNeedsTunnel = errors.New("joining a network as an admin needs the admin channel inside VLESS, which this build of kvn does not have (it reaches servers over SSH only); use the kvn built by \"make build\" or the app")

// AdminJoin starts joining the network of an admin invite: it makes this
// device's admin key and returns the request for the main device. The
// same invite again returns the same request; another one is refused
// while a join is pending (busy).
func (a *Admin) AdminJoin(ctx context.Context, req JoinRequest) (*JoinInfo, error) {
	if a.Tunnel == nil {
		return nil, errJoinNeedsTunnel
	}
	inv, err := parseAdminInvite(req.Link)
	if err != nil {
		return nil, err
	}
	withSSH := inv.SSH
	if req.SSH != nil {
		if *req.SSH && !inv.SSH {
			return nil, errorf(CodeBadRequest, "the admin invite offers no server login; ask the main device for one that does")
		}
		withSSH = *req.SSH
	}
	name := req.Name
	if name == "" {
		name = inv.DeviceName
	}
	if !adminlink.ValidName(name) {
		return nil, errorf(CodeBadRequest, "name this device: 1-%d bytes of text without control characters", adminlink.MaxNameLen)
	}
	if !time.Now().Before(inv.ExpiresAt) {
		return nil, errorf(CodePairingExpired, "the admin invite expired at %s; ask for a new one", inv.ExpiresAt.Local().Format("2006-01-02 15:04"))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.recovering:
		return nil, errorf(CodeBusy, "a root recovery into this home is running")
	case a.Home.Initialized():
		return nil, errorf(CodeAlreadyInitialized, "this device already manages a network; to join another, leave it first")
	case a.Home.JoinPending():
		var st joinState
		if err := a.Home.JoinState(&st); err != nil {
			return nil, err
		}
		if cur, err := adminlink.ParseInvite(st.Link); err == nil && cur.PairingID == inv.PairingID && cur.ClusterID() == inv.ClusterID() {
			return a.joinInfo()
		}
		return nil, errorf(CodeBusy, "this device is already joining with another admin invite; cancel that first")
	}
	st := &joinState{Link: strings.TrimSpace(req.Link), Name: name, Platform: a.platform(), SSH: withSSH, StartedAt: time.Now().UTC()}
	if _, err := a.Home.StartJoin(st, withSSH); err != nil {
		return nil, err
	}
	return a.joinInfo()
}

// loadJoin reads the pending join (the caller holds a.mu).
func (a *Admin) loadJoin() (*joinState, *adminlink.Invite, ed25519.PrivateKey, error) {
	var st joinState
	if err := a.Home.JoinState(&st); err != nil {
		return nil, nil, nil, err
	}
	inv, err := adminlink.ParseInvite(st.Link)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the pending join is damaged: %w; cancel it and start again", err)
	}
	priv, err := a.Home.JoinKey()
	if err != nil {
		return nil, nil, nil, err
	}
	return &st, inv, priv, nil
}

// joinInfo describes the pending join (the caller holds a.mu).
func (a *Admin) joinInfo() (*JoinInfo, error) {
	st, inv, priv, err := a.loadJoin()
	if err != nil {
		return nil, err
	}
	req := &adminlink.Request{ClusterID: inv.ClusterID(), PairingID: inv.PairingID, AdminKey: priv.Public().(ed25519.PublicKey),
		Platform: st.Platform, Name: st.Name}
	if st.SSH {
		line, err := a.Home.JoinSSH()
		if err != nil {
			return nil, err
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			return nil, fmt.Errorf("the pending join's SSH key is damaged: %w; cancel it and start again", err)
		}
		var edpub ed25519.PublicKey
		if cpub, ok := pub.(ssh.CryptoPublicKey); ok {
			edpub, _ = cpub.CryptoPublicKey().(ed25519.PublicKey)
		}
		if edpub == nil {
			return nil, errors.New("the pending join's SSH key is not ed25519; cancel it and start again")
		}
		req.SSHKey = edpub
	}
	if err := req.Seal(inv.Secret); err != nil {
		return nil, err
	}
	link, err := req.Encode()
	if err != nil {
		return nil, err
	}
	return &JoinInfo{ClusterID: inv.ClusterID(), ClusterName: inv.ClusterName, Name: st.Name, Platform: st.Platform, Request: link,
		KeyID: req.KeyID(), Fingerprint: req.Fingerprint(), ExpiresAt: inv.ExpiresAt, SSH: st.SSH}, nil
}

// AdminJoinCancel forgets a pending join and its key. A running
// AdminJoinWait stops at its next round.
func (a *Admin) AdminJoinCancel(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Home.Initialized() || !a.Home.JoinPending() {
		return errorf(CodeNotFound, "this device is not joining a network")
	}
	return a.Home.CancelJoin()
}

// joinStill reports whether the join with link is still pending (the
// caller holds a.mu).
func (a *Admin) joinStill(link string) bool {
	var st joinState
	return !a.Home.Initialized() && a.Home.JoinState(&st) == nil && st.Link == link
}

var errJoinCancelled = fmt.Errorf("the admin join was cancelled: %w", context.Canceled)

// joinNode is one node of the invite while waiting.
type joinNode struct {
	n    adminlink.Node
	api  *agentapi.Client
	stop func()
	// bad: the node cannot be used (it answered as another node, is not
	// in the cluster, or gave records that do not check).
	bad bool
	// said is the last thing logged about it (each change is logged once).
	said string
}

func (jn *joinNode) close() {
	if jn.stop != nil {
		jn.stop()
	}
	jn.api, jn.stop = nil, nil
}

// AdminJoinWait waits for the grant of the pending join and then makes the
// home (see the comment at the top). It can be repeated, after a restart
// too: the pending join is kept until the home is made or the join is
// cancelled.
func (a *Admin) AdminJoinWait(ctx context.Context) (*ClusterInfo, error) {
	a.mu.Lock()
	var st *joinState
	var inv *adminlink.Invite
	var priv ed25519.PrivateKey
	err := func() error {
		switch {
		case a.joining:
			return errorf(CodeBusy, "the wait for the grant is running already")
		case a.Home.Initialized():
			return errorf(CodeAlreadyInitialized, "this device already manages a network")
		case !a.Home.JoinPending():
			return errorf(CodeNotFound, "this device is not joining a network; open an admin invite first")
		case a.Tunnel == nil:
			return errJoinNeedsTunnel
		}
		var err error
		st, inv, priv, err = a.loadJoin()
		return err
	}()
	if err == nil {
		a.joining = true
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer func() {
		a.mu.Lock()
		a.joining = false
		a.mu.Unlock()
	}()

	jr, _ := reporter(ctx).(JoinReporter)
	lastState := ""
	progress := func(state, node string) {
		if jr != nil && state+node != lastState {
			jr.JoinProgress(state, node)
		}
		lastState = state + node
	}
	nodes := make([]*joinNode, len(inv.Nodes))
	for i, n := range inv.Nodes {
		nodes[i] = &joinNode{n: n}
	}
	defer func() {
		for _, jn := range nodes {
			jn.close()
		}
	}()
	say := func(jn *joinNode, format string, args ...any) {
		if msg := fmt.Sprintf(format, args...); msg != jn.said {
			jn.said = msg
			logf(ctx, "%s (%s): %s", jn.n.ID, jn.n.Address, msg)
		}
	}
	interval := a.JoinPollInterval
	if interval == 0 {
		interval = DefaultJoinPollInterval
	}
	deadline := inv.ExpiresAt.Add(joinGrace)
	logf(ctx, "waiting for the main device to confirm this device (fingerprint %s)", adminlink.Fingerprint(string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))))
	answeredEver := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a.mu.Lock()
		still := a.joinStill(st.Link)
		a.mu.Unlock()
		if !still {
			return nil, errJoinCancelled
		}
		answered, offClock, usable := 0, 0, 0
		for _, jn := range nodes {
			if jn.bad {
				continue
			}
			usable++
			info, err := a.joinInfoCall(ctx, jn, inv, priv)
			var ae *agentapi.APIError
			switch {
			case err == nil && info.NodeID != jn.n.ID:
				say(jn, "answered as node %s; not using it", info.NodeID)
				jn.bad = true
				jn.close()
			case err == nil:
				answered++
				answeredEver = true
				progress(JoinGranted, jn.n.ID)
				res, err := a.joinBootstrap(ctx, jn, st, inv, priv, func() { progress(JoinSyncing, jn.n.ID) })
				if err == nil {
					return res, nil
				}
				var bad *badNode
				if !errors.As(err, &bad) {
					if ctx.Err() == nil && errors.Is(err, errReadRecords) {
						say(jn, "%v; trying again", err) // the connection failed: again next round
						jn.close()
						continue
					}
					return nil, err
				}
				say(jn, "%v; trying the other servers", err)
				jn.bad = true
				jn.close()
			case errors.As(err, &ae):
				answered++
				answeredEver = true
				switch ae.Code {
				case agentapi.CodeUnauthorized:
					if strings.Contains(ae.Message, "time is off") {
						offClock++
						say(jn, "this device's clock is off")
					} else {
						say(jn, "not confirmed yet")
					}
				case agentapi.CodeWrongCluster:
					return nil, errorf(CodeWrongCluster, "the server is in another network now (the network moved to a new root key): the admin invite is out of date; ask for a new one")
				case agentapi.CodeNodeRemoved, agentapi.CodeWrongNode:
					say(jn, "%v; not using it", err)
					jn.bad = true
					jn.close()
				default:
					say(jn, "%v", err)
				}
			default:
				say(jn, "no answer: %v", err)
			}
		}
		switch {
		case usable == 0:
			return nil, errorf(CodeServerUnreachable, "none of the servers of the admin invite can be used (see the log); ask for a new invite")
		case answered > 0 && offClock == answered:
			return nil, errorf(CodeClockSkew, "the servers refuse this device's requests because its clock is off by more than %d minutes; set the clock and try again", int(agentapi.AdminMaxClockSkew/time.Minute))
		case answered == 0:
			progress(JoinUnreachable, "")
		default:
			progress(JoinWaiting, "")
		}
		if time.Now().After(deadline) {
			if !answeredEver {
				return nil, errorf(CodeServerUnreachable, "no server of the admin invite answered before it expired")
			}
			return nil, errorf(CodePairingExpired, "the main device did not confirm this device before the admin invite expired; ask for a new one")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// joinInfoCall asks a node of the invite for /v1/info inside VLESS, signed
// with the pending key; the tunnel is kept between rounds and opened
// again after a failure of the connection.
func (a *Admin) joinInfoCall(ctx context.Context, jn *joinNode, inv *adminlink.Invite, priv ed25519.PrivateKey) (*agentapi.Info, error) {
	timeout := a.VLESSTimeout
	if timeout == 0 {
		timeout = DefaultVLESSTimeout
	}
	octx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if jn.api == nil {
		ep := VLESSEndpoint{NodeID: jn.n.ID, Address: jn.n.Address, Port: jn.n.Port, SNI: jn.n.SNI, PublicKey: jn.n.PublicKey,
			ShortID: jn.n.ShortID, Fingerprint: jn.n.FingerprintOrDefault(), UUID: inv.PeerUUID}
		dial, stop, err := a.Tunnel(octx, ep)
		if err != nil {
			return nil, err
		}
		api := agentapi.NewClient(agentapi.AdminServiceHost, func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, agentapi.AdminServiceAddr)
		})
		me := string(state.KeyIDOf(priv.Public().(ed25519.PublicKey)))
		api.Sign = agentapi.AdminSigner(priv, inv.ClusterID(), me, jn.n.ID, time.Now)
		jn.api, jn.stop = api, func() { api.HTTP.CloseIdleConnections(); stop() }
	}
	info, err := jn.api.Info(octx)
	if err != nil {
		var ae *agentapi.APIError
		if !errors.As(err, &ae) {
			jn.close()
			err = unwrapURL(err)
		}
		return nil, err
	}
	return info, nil
}

// badNode is a node that accepted the pending key but whose records do not
// check: it is not used again.
type badNode struct{ err error }

func (b *badNode) Error() string { return b.err.Error() }

// errReadRecords marks a failed /v1/sync (the connection, not the node's
// content): tried again.
var errReadRecords = errors.New("read records")

// joinBootstrap takes every record from a node that accepted the pending
// key, checks them and makes the home, then syncs with every node of the
// records.
func (a *Admin) joinBootstrap(ctx context.Context, jn *joinNode, st *joinState, inv *adminlink.Invite, priv ed25519.PrivateKey, syncing func()) (*ClusterInfo, error) {
	syncing()
	resp, err := jn.api.Sync(ctx, agentapi.SyncRequest{Digest: state.Digest{}})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errReadRecords, unwrapURL(err))
	}
	rep := state.NewReplica(inv.RootKey)
	if _, errs := rep.ApplyAll(resp.Missing); len(errs) > 0 {
		return nil, &badNode{fmt.Errorf("its records do not check with the network's root key: %v", errs[0])}
	}
	pub := priv.Public().(ed25519.PublicKey)
	if k := rep.AdminKey(state.KeyIDOf(pub)); k == nil || !bytes.Equal(k, pub) {
		return nil, &badNode{errors.New("its records hold no grant of this device's key")}
	}
	v, _ := model.NewView(rep)
	name := v.ClusterName
	if name == "" {
		name = inv.ClusterName
	}
	if name == "" {
		name = "kvn"
	}
	a.mu.Lock()
	if !a.joinStill(st.Link) {
		a.mu.Unlock()
		return nil, errJoinCancelled
	}
	err = a.Home.CompleteJoin(admin.Config{ClusterName: name, ClusterID: inv.ClusterID(), RootKey: inv.RootKey}, rep)
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	logf(ctx, "this device is now an admin of network %q (%s); %d records taken from %s", name, inv.ClusterID(), len(rep.Records()), jn.n.ID)
	if st.SSH {
		if adminSSHLines(rep)[string(state.KeyIDOf(pub))] != "" {
			logf(ctx, "it may log in to the servers with its own SSH key (a co-owner)")
		} else {
			logf(ctx, "warning: the main device granted no server login: this device manages the network inside VLESS only")
		}
	}
	logf(ctx, "keep this device locked: its admin data holds the access of every device of the network")
	jn.close()
	// The node may not have given everything (docs/ADMINS.md, 3.5): a
	// sync with every node of the records.
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, err := a.open(ctx, true); err == nil {
		c.Close()
	} else {
		logf(ctx, "warning: sync with the servers: %v", err)
	}
	return a.clusterInfo()
}

// unwrapURL drops the request from a transport error (it is always the
// same request): only what went wrong.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
