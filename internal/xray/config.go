// Package xray renders the xray-core server config and talks to a running
// xray through its API (by invoking the xray binary's "api" subcommands,
// which avoids linking xray-core or gRPC into the agent).
package xray

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"

	"kvn/internal/clientapi"
	"kvn/internal/model"
	"kvn/internal/vless"
)

// InboundTag is the tag of the VLESS inbound; users are added to and
// removed from it through the API.
const InboundTag = "vless-in"

// User is one VLESS user. Email carries the device ID; xray keys per-user
// traffic stats by it.
type User struct {
	Email string `json:"email"`
	UUID  string `json:"id"`
}

// ServerConfig is everything the rendered config depends on.
type ServerConfig struct {
	// APIAddr is the loopback address of the xray API, e.g. 127.0.0.1:10085.
	APIAddr string
	// Inbound is nil while the node has no VLESS settings yet; xray then
	// runs with the API only.
	Inbound *Inbound
	// ClientAPIAddr and EnrollAPIAddr are the agent's loopback client API
	// listeners for devices and for the enrollment user (empty: none).
	ClientAPIAddr string
	EnrollAPIAddr string
}

// Outbound tags of the client API.
const (
	TagClientAPI = "client-api"
	TagEnrollAPI = "client-api-enroll"
)

type Inbound struct {
	Port       int
	SNI        string
	Dest       string
	PrivateKey string
	ShortIDs   []string
	Users      []User
}

// blockedIPs are destinations VPN clients must never reach through the
// node: loopback (agent and xray APIs), private, link-local and CGNAT
// ranges, and the cloud metadata address.
var blockedIPs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::/128", "::1/128", "fc00::/7", "fe80::/10",
}

// Render returns the xray config as JSON. Output is deterministic: users are
// sorted by email.
func Render(c ServerConfig) ([]byte, error) {
	inbounds := []any{}
	if in := c.Inbound; in != nil {
		users := append([]User(nil), in.Users...)
		sort.Slice(users, func(i, j int) bool { return users[i].Email < users[j].Email })
		clients := make([]any, 0, len(users))
		for _, u := range users {
			clients = append(clients, map[string]any{
				"id": u.UUID, "email": u.Email, "flow": vless.Flow, "level": 0,
			})
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      InboundTag,
			"listen":   "0.0.0.0",
			"port":     in.Port,
			"protocol": "vless",
			"settings": map[string]any{"clients": clients, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        in.Dest,
					"xver":        0,
					"serverNames": []string{in.SNI},
					"privateKey":  in.PrivateKey,
					"shortIds":    in.ShortIDs,
				},
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		})
	}
	outbounds := []any{
		// Resolve domains on the node (sockopt: freedom's own
		// "settings.domainStrategy" is deprecated in xray 26). With
		// UseIP alone xray dials one resolved address at random, so on
		// a node without working IPv6 a share of connections to
		// dual-stack sites failed ("network is unreachable" on every
		// retry, the client sees EOF). Happy eyeballs tries IPv4 and
		// IPv6 and keeps whichever connects.
		map[string]any{"tag": "direct", "protocol": "freedom",
			"streamSettings": map[string]any{"sockopt": map[string]any{
				"domainStrategy": "UseIP",
				"happyEyeballs": map[string]any{
					"tryDelayMs": 250, "prioritizeIPv6": false, "interleave": 1, "maxConcurrentTry": 4,
				},
			}}},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	}
	rules := clientAPIRules(c)
	for _, x := range []struct{ tag, addr string }{{TagClientAPI, c.ClientAPIAddr}, {TagEnrollAPI, c.EnrollAPIAddr}} {
		if x.addr != "" {
			outbounds = append(outbounds, clientAPIOutbound(x.tag, x.addr))
		}
	}
	rules = append(rules,
		map[string]any{"domain": []string{"full:localhost", "domain:localhost"}, "outboundTag": "block"},
		map[string]any{"ip": blockedIPs, "outboundTag": "block"},
	)
	cfg := map[string]any{
		// Access log is off: the agent must not record client destinations.
		"log": map[string]any{"loglevel": "warning", "access": "none", "dnsLog": false},
		"api": map[string]any{
			"tag":      "api",
			"listen":   c.APIAddr,
			"services": []string{"HandlerService", "StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{
				"statsUserUplink": true, "statsUserDownlink": true,
			}},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules":          rules,
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// clientAPIRules route the client API (docs/M2.md, 3.5). They come before
// the blocks of loopback and private addresses, and in this order:
//
//  1. the enrollment user to the service name -> the enrollment listener;
//  2. the enrollment user, anything else -> block (no Internet, nothing
//     on the node, no DNS lookups: the rule matches before any IP
//     resolution);
//  3. any other user to the service name -> the device listener.
//
// Routing sees the sniffed name (HTTP Host, TLS SNI) when there is one, so
// a request can reach a listener only by naming the service; whatever the
// address, the outbound always goes to its fixed loopback listener, and
// the admin API and the xray API stay blocked. A name that is not matched
// leaves through "direct", where ".invalid" does not resolve.
func clientAPIRules(c ServerConfig) []any {
	enroll := []string{model.EnrollmentUserID}
	service := []string{"full:" + clientapi.ServiceHost}
	var rules []any
	if c.EnrollAPIAddr != "" {
		rules = append(rules, map[string]any{"user": enroll, "domain": service, "network": "tcp", "outboundTag": TagEnrollAPI})
	}
	rules = append(rules, map[string]any{"user": enroll, "outboundTag": "block"})
	if c.ClientAPIAddr != "" {
		rules = append(rules, map[string]any{"domain": service, "network": "tcp", "outboundTag": TagClientAPI})
	}
	return rules
}

// clientAPIOutbound sends every connection to one loopback listener.
// xray 26's freedom blocks private addresses for connections from a VLESS
// inbound by default; the final rule allows exactly this listener.
func clientAPIOutbound(tag, addr string) map[string]any {
	ap, _ := netip.ParseAddrPort(addr)
	host := netip.PrefixFrom(ap.Addr(), ap.Addr().BitLen()).String()
	port := strconv.Itoa(int(ap.Port()))
	return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{
		"redirect": addr,
		"finalRules": []any{map[string]any{
			"action": "allow", "network": "tcp", "ip": []string{host}, "port": port,
		}},
	}}
}

// StaticPart renders the config with the user list removed. If it differs
// from the running config's static part, users alone cannot be patched
// through the API and xray needs a restart.
func StaticPart(c ServerConfig) ([]byte, error) {
	if c.Inbound != nil {
		in := *c.Inbound
		in.Users = nil
		c.Inbound = &in
	}
	return Render(c)
}
