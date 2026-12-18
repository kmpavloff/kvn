package engine

import (
	"fmt"
	"strings"
	"sync"
	"syscall"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"

	"kvn/core/internal/xrayconf"
	"kvn/core/profile"
)

// SocketProtector keeps the engine's own sockets out of the tunnel. On
// Android implement it with VpnService.protect(fd); Apple packet tunnel
// providers do not need it (their own traffic bypasses the tunnel).
type SocketProtector interface {
	Protect(fd int32) bool
}

var protection struct {
	sync.RWMutex
	p    SocketProtector
	once sync.Once
}

// SetSocketProtector sets the process-wide protector (nil removes it).
// Call before Start.
//
// Once a protector was set, xray's system resolver ("localhost" DNS
// server, used for names that go direct when the platform passes no
// direct_dns) switches for the life of the process from the platform's
// resolver to Go's own, which on Android has no configuration (no
// /etc/resolv.conf) and asks 127.0.0.1:53: on Android, names that go
// direct then do not resolve. The kvn app sets no protector (it excludes
// itself from its VPN); nil before any protector registers nothing.
func SetSocketProtector(protector SocketProtector) {
	if protector == nil {
		protection.Lock()
		protection.p = nil
		protection.Unlock()
		return
	}
	protection.once.Do(func() {
		// xray's controllers cannot be removed, so register one that
		// forwards to the current protector.
		internet.RegisterDialerController(protectConn)
		internet.RegisterListenerController(protectConn)
	})
	protection.Lock()
	protection.p = protector
	protection.Unlock()
}

func protectConn(network, address string, c syscall.RawConn) error {
	protection.RLock()
	p := protection.p
	protection.RUnlock()
	if p == nil {
		return nil
	}
	var ok bool
	if err := c.Control(func(fd uintptr) { ok = p.Protect(int32(fd)) }); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("engine: socket protector refused fd for %s", network)
	}
	return nil
}

// ProfileFromLink builds a profile (JSON) from one vless:// link, or from
// several separated by newlines (in order of preference).
func ProfileFromLink(links string) (string, error) {
	var ls []string
	for _, l := range strings.Split(links, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			ls = append(ls, l)
		}
	}
	p, err := profile.FromLinks(ls...)
	if err != nil {
		return "", err
	}
	b, err := p.JSON()
	return string(b), err
}

// ValidateProfile checks a profile without starting anything.
func ValidateProfile(profileJSON string) error {
	_, err := profile.Parse([]byte(profileJSON))
	return err
}

// XrayConfig returns the xray JSON config the engine would run, for
// diagnostics. It contains the device credential; do not export it
// unredacted.
func XrayConfig(profileJSON string, opts *Options) (string, error) {
	if opts == nil {
		opts = NewOptions()
	}
	p, err := profile.Parse([]byte(profileJSON))
	if err != nil {
		return "", err
	}
	xo, err := xrayOptions(*opts)
	if err != nil {
		return "", err
	}
	b, err := xrayconf.Build(p, xo)
	return string(b), err
}

// CoreVersion is the embedded xray-core version.
func CoreVersion() string { return core.Version() }
