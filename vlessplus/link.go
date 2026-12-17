package vlessplus

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Link format (the usual vless:// share link shape):
//
//	vless://<uuid>@px.example.org:8443?encryption=none&security=reality&sni=px.example.org&fp=chrome&pbk=<public-key>&sid=<short-id>&type=tcp#name
//
// sni defaults to the host (own domain): dest is Domain:443, the
// local PX camouflage site, so link host and sni are the same name.
//
// Note: pbk/sid here are vlessplus keys. The link looks like an Xray
// REALITY link but only a vless client/server pair can use it;
// the auth token and certificate derivation are our own (SPEC.md).
func (c ClientConfig) Link(name string) string {
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(c.UUID),
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(c.Port)),
		Fragment: name,
	}
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", "reality")
	sni := c.SNI
	if sni == "" {
		sni = c.Host
	}
	q.Set("sni", sni)
	fp := c.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	q.Set("fp", fp)
	q.Set("pbk", c.PublicKey)
	if c.ShortID != "" {
		q.Set("sid", c.ShortID)
	}
	q.Set("type", "tcp")
	if c.Flow != "" {
		q.Set("flow", c.Flow)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func ParseLink(link string) (ClientConfig, string, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "vless" || u.User == nil {
		return ClientConfig{}, "", ErrProtocol
	}
	uuidStr := u.User.Username()
	if _, err := ParseUUID(uuidStr); err != nil {
		return ClientConfig{}, "", err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || host == "" || port < 1 || port > 65535 {
		return ClientConfig{}, "", ErrProtocol
	}
	q := u.Query()
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		return ClientConfig{}, "", fmt.Errorf("vlessplus: encryption=%s unsupported (only none)", enc)
	}
	if sec := q.Get("security"); sec != "reality" {
		return ClientConfig{}, "", fmt.Errorf("vlessplus: security=%q unsupported (only reality)", sec)
	}
	if typ := q.Get("type"); typ != "" && typ != "tcp" {
		return ClientConfig{}, "", fmt.Errorf("vlessplus: type=%s unsupported (only tcp)", typ)
	}
	// flow=xtls-rprx-vision links are accepted and run in ordinary
	// mux/classic mode: vision itself is not implemented (mux
	// removes the per-connection handshake vision optimises
	// around), so the value is preserved but otherwise ignored.
	flow := q.Get("flow")
	switch flow {
	case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
	default:
		return ClientConfig{}, "", fmt.Errorf("vlessplus: flow=%s unsupported", flow)
	}
	pbk := q.Get("pbk")
	if _, err := ParseRealityPublicKey(pbk); err != nil {
		return ClientConfig{}, "", fmt.Errorf("vlessplus: bad or missing pbk")
	}
	sid := q.Get("sid")
	if _, err := ParseShortID(sid); err != nil {
		return ClientConfig{}, "", err
	}
	fp := q.Get("fp")
	if _, err := fingerprintID(fp); err != nil {
		return ClientConfig{}, "", err
	}
	cfg := ClientConfig{
		Host:        host,
		Port:        port,
		UUID:        uuidStr,
		PublicKey:   pbk,
		ShortID:     sid,
		SNI:         q.Get("sni"),
		Fingerprint: fp,
		Flow:        flow,
	}
	return cfg, u.Fragment, nil
}
