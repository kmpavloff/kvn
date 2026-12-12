// Package vless builds and parses vless:// share links for VLESS + Reality
// (XTLS Vision), generates Reality keys, and renders a minimal xray client
// config from a link.
package vless

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"kvn/internal/model"
)

const Flow = "xtls-rprx-vision"

// Link is the content of a vless:// URL.
type Link struct {
	UUID        string
	Host        string
	Port        int
	SNI         string
	PublicKey   string
	ShortID     string
	Fingerprint string
	Flow        string
	Name        string
}

// NewLink combines a node's public parameters and a device's credential.
func NewLink(node *model.Node, dev *model.Device, name string) (*Link, error) {
	if node.VLESS == nil {
		return nil, errors.New("vless: node has no vless settings")
	}
	v := node.VLESS
	fp := v.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	return &Link{
		UUID:        dev.VLESSUUID,
		Host:        node.Address,
		Port:        v.Port,
		SNI:         v.SNI,
		PublicKey:   v.PublicKey,
		ShortID:     v.ShortIDs[0],
		Fingerprint: fp,
		Flow:        Flow,
		Name:        name,
	}, nil
}

// String renders the link in the de facto standard format understood by
// v2rayN, v2rayNG, Hiddify, Streisand, sing-box importers and others.
func (l *Link) String() string {
	q := url.Values{}
	q.Set("type", "tcp")
	q.Set("encryption", "none")
	q.Set("security", "reality")
	q.Set("flow", l.Flow)
	q.Set("sni", l.SNI)
	q.Set("fp", l.Fingerprint)
	q.Set("pbk", l.PublicKey)
	q.Set("sid", l.ShortID)
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(l.UUID),
		Host:     net.JoinHostPort(l.Host, strconv.Itoa(l.Port)),
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	return u.String()
}

// Parse parses a vless:// link produced by String (or a compatible one).
func Parse(s string) (*Link, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "vless" || u.User == nil {
		return nil, errors.New("vless: not a vless link")
	}
	q := u.Query()
	if q.Get("security") != "reality" {
		return nil, errors.New("vless: only reality links are supported")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, fmt.Errorf("vless: bad port: %w", err)
	}
	return &Link{
		UUID:        u.User.Username(),
		Host:        u.Hostname(),
		Port:        port,
		SNI:         q.Get("sni"),
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		Fingerprint: q.Get("fp"),
		Flow:        q.Get("flow"),
		Name:        u.Fragment,
	}, nil
}

// ClientConfig renders an xray client config that exposes a SOCKS5 proxy
// on 127.0.0.1:socksPort and sends everything through the link.
func ClientConfig(l *Link, socksPort int) ([]byte, error) {
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"udp": false},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": l.Host, "port": l.Port,
				"users": []any{map[string]any{"id": l.UUID, "encryption": "none", "flow": l.Flow}},
			}}},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "reality",
				"realitySettings": map[string]any{
					"serverName": l.SNI, "fingerprint": l.Fingerprint,
					"publicKey": l.PublicKey, "shortId": l.ShortID,
				},
			},
		}},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

var b64 = base64.RawURLEncoding

// GenerateRealityKey returns a new X25519 key pair encoded as xray expects
// (unpadded base64url).
func GenerateRealityKey() (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return b64.EncodeToString(k.Bytes()), b64.EncodeToString(k.PublicKey().Bytes()), nil
}

// RealityPublicKey derives the public key from an encoded private key.
func RealityPublicKey(priv string) (string, error) {
	raw, err := b64.DecodeString(priv)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(k.PublicKey().Bytes()), nil
}
