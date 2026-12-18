// Package routing is split tunnelling by address on the device side
// (docs/M5.md): the formats of lists and how they are parsed (parse.go),
// the device's settings and how they and the network's rules compile into
// the engine's routing (compile.go), and what the compiled rules do with
// one name or address (check.go), with xray's matching semantics.
//
// The engine and the Apple extension know only the compiled result
// (profile.Routing); modes, layers and sources stay here and in
// kvn/core/client. Nothing here logs entries: they are personal.
package routing

import (
	"errors"
	"fmt"

	"kvn/core/profile"
)

// Modes of the device's settings (docs/M5.md, 1 and 3.1).
const (
	// ModeNetwork follows the network's mode; without one, ModeAll.
	ModeNetwork = "network"
	// ModeAll: everything through the tunnel, lists are not applied.
	ModeAll = "all"
	// ModeExcept: through the tunnel by default; "direct" lists go direct.
	ModeExcept = "except"
	// ModeOnly: direct by default; "proxy" lists go through the tunnel.
	ModeOnly = "only"
)

// Where a decision comes from (check results, Origin.Via).
const (
	ViaLAN         = "lan"
	ViaDeviceRule  = "device_rule"
	ViaDeviceList  = "device_list"
	ViaNetworkList = "network_list"
	ViaDefault     = "default"
)

// Limits of the device's settings (docs/M5.md, 6.3); the limits of the
// compiled rules are profile's.
const (
	MaxRules     = 1000    // "my sites" entries of one access
	MaxLists     = 16      // lists of one access
	MaxFileBytes = 8 << 20 // an imported or downloaded list
	maxIDLen     = 64
	maxNameLen   = 200
)

// Limits are the limits as routing.get reports them.
type Limits struct {
	Domains   int `json:"domains"`
	CIDRs     int `json:"cidrs"`
	Keywords  int `json:"keywords"`
	Regexps   int `json:"regexps"`
	Rules     int `json:"rules"`
	Lists     int `json:"lists"`
	FileBytes int `json:"file_bytes"`
}

// AllLimits are the current limits.
var AllLimits = Limits{Domains: profile.MaxDomains, CIDRs: profile.MaxCIDRs, Keywords: profile.MaxKeywords,
	Regexps: profile.MaxRegexps, Rules: MaxRules, Lists: MaxLists, FileBytes: MaxFileBytes}

// ErrInvalid marks a list that is not in a format this package reads (or
// in none at all): too many lines that do not parse, or no entries.
var ErrInvalid = errors.New("routing: list not recognised")

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

// LimitError is a size limit exceeded; profile.LimitError for the limits of
// the format, this one for the device's own.
type LimitError = profile.LimitError
