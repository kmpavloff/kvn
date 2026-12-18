package routing

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// MaxURLLen is the longest URL of a list by URL (docs/M5.md, 4.1).
const MaxURLLen = 512

// ErrURLRefused marks a URL a list may not be downloaded from.
var ErrURLRefused = errors.New("routing: URL not allowed")

func refused(why string) error { return &urlError{why} }

type urlError struct{ why string }

func (e *urlError) Error() string   { return "URL not allowed: " + e.why }
func (e *urlError) Is(t error) bool { return t == ErrURLRefused }

// CheckListURL checks a URL a list is downloaded from, the user's and every
// redirect's (docs/M5.md, 6.2): https only, no user name or password, at
// most MaxURLLen bytes, and a host that is a public name or address — not
// an IP literal of a private, loopback, link-local or otherwise special
// network, not localhost, not a name in .invalid, .local or .localhost,
// not a name without a dot. Through the tunnel such a host would reach the
// node itself (api.kvn.invalid is the node's client API) or nothing. The
// errors name the rule, not the URL.
func CheckListURL(raw string) error {
	if len(raw) > MaxURLLen {
		return refused("longer than 512 bytes")
	}
	return CheckRedirectURL(raw)
}

// MaxRedirectURLLen bounds a redirect's URL: longer than a list's own
// (MaxURLLen), since file hosts redirect to signed URLs (a GitHub release
// asset's is about 900 bytes).
const MaxRedirectURLLen = 4096

// CheckRedirectURL checks a URL a list's download is redirected to: the
// rules of CheckListURL with MaxRedirectURLLen.
func CheckRedirectURL(raw string) error {
	if len(raw) > MaxRedirectURLLen {
		return refused("longer than 4096 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return refused("does not parse")
	}
	if u.Scheme != "https" {
		return refused("not https")
	}
	if u.User != nil {
		return refused("has a user name")
	}
	if u.Opaque != "" {
		return refused("not a hierarchical URL")
	}
	return CheckListHost(u.Hostname())
}

// CheckListHost checks the host of a list's URL (CheckListURL).
func CheckListHost(host string) error {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" {
		return refused("no host")
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if !publicAddr(a) {
			return refused("a private or special address")
		}
		return nil
	}
	if !strings.Contains(h, ".") {
		return refused("a name without a dot")
	}
	for _, zone := range []string{"localhost", "invalid", "local"} {
		if h == zone || strings.HasSuffix(h, "."+zone) {
			return refused("a local or reserved name")
		}
	}
	if _, ok := normalizeName(h); !ok {
		return refused("not a host name")
	}
	return nil
}

// publicAddr: a global unicast address outside the local networks
// (profile.LANCIDRs: private, loopback, link-local, shared address space,
// multicast).
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !inLAN(a)
}
