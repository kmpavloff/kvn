package profile

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"kvn/internal/invite"
)

// FlowVision is the only VLESS flow kvn uses.
const FlowVision = "xtls-rprx-vision"

// ParseVLESSLink parses a vless:// share link for VLESS + Reality over raw
// TCP, as produced by kvn (internal/vless) and common third-party panels.
func ParseVLESSLink(link string) (*Server, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, fmt.Errorf("vless link: %w", err)
	}
	if u.Scheme != "vless" || u.User == nil || u.User.Username() == "" {
		return nil, errors.New("vless link: not a vless:// link with a user id")
	}
	q := u.Query()
	if s := q.Get("security"); s != "reality" {
		return nil, fmt.Errorf("vless link: security %q not supported (want reality)", s)
	}
	if t := q.Get("type"); t != "" && t != "tcp" && t != "raw" {
		return nil, fmt.Errorf("vless link: transport %q not supported (want tcp)", t)
	}
	if e := q.Get("encryption"); e != "" && e != "none" {
		return nil, fmt.Errorf("vless link: encryption %q not supported", e)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, fmt.Errorf("vless link: bad port %q", u.Port())
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	v := &VLESS{
		Address:     u.Hostname(),
		Port:        port,
		UUID:        u.User.Username(),
		Flow:        q.Get("flow"),
		SNI:         q.Get("sni"),
		Fingerprint: fp,
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		SpiderX:     q.Get("spx"),
	}
	if err := v.validate(); err != nil {
		return nil, err
	}
	return &Server{
		ID:       "vless:" + u.Host,
		Name:     u.Fragment,
		Protocol: ProtocolVLESS,
		VLESS:    v,
	}, nil
}

// FromLinks builds a profile from one or more share links (in order of
// preference).
func FromLinks(links ...string) (*Profile, error) {
	p := &Profile{Version: Version}
	for _, l := range links {
		s, err := ParseVLESSLink(l)
		if err != nil {
			return nil, err
		}
		if p.Name == "" {
			p.Name = s.Name
		}
		p.Servers = append(p.Servers, *s)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// ParseInviteLink parses a kvn:// invite link (format and strict checks:
// package kvn/internal/invite).
func ParseInviteLink(link string) (*invite.Invite, error) { return invite.Parse(link) }

// FromInvite builds the enrollment profile of an invite: every node of the
// link with the enrollment user's credential, which reaches only the
// nodes' enrollment API.
func FromInvite(inv *invite.Invite) (*Profile, error) {
	p := &Profile{Version: Version, Name: "enrollment"}
	for _, n := range inv.Nodes {
		p.Servers = append(p.Servers, Server{
			ID:       "vless:" + n.Address,
			Protocol: ProtocolVLESS,
			VLESS: &VLESS{Address: n.Address, Port: n.Port, UUID: inv.EnrollUUID, Flow: FlowVision,
				SNI: n.SNI, Fingerprint: n.FingerprintOrDefault(), PublicKey: n.PublicKey, ShortID: n.ShortID},
		})
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}
