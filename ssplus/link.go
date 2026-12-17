package ssplus

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Link format:
//
//	ss://<base64-psk>@host:443?udp=30000-30099&tcp=443,2053&sni=example.com#name
func (c ClientConfig) Link(name string) string {
	u := url.URL{Scheme: "ss",
		User:     url.User(base64.RawURLEncoding.EncodeToString(c.PSK)),
		Host:     fmt.Sprintf("%s:%d", c.Host, c.Port),
		Fragment: name}
	q := url.Values{}
	if len(c.UDPPorts) > 0 {
		q.Set("udp", portRange(c.UDPPorts))
	}
	if len(c.AltPorts) > 0 {
		parts := make([]string, len(c.AltPorts))
		for i, p := range c.AltPorts {
			parts[i] = strconv.Itoa(p)
		}
		q.Set("tcp", strings.Join(parts, ","))
	}
	if c.SNI != "" && c.SNI != c.Host {
		q.Set("sni", c.SNI)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func portRange(ports []int) string {
	lo, hi := ports[0], ports[0]
	for _, p := range ports {
		if p < lo {
			lo = p
		}
		if p > hi {
			hi = p
		}
	}
	if hi-lo+1 == len(ports) && hi > lo {
		return fmt.Sprintf("%d-%d", lo, hi)
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

func parsePorts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || b < a || b-a > 1000 {
				return nil, ErrProtocol
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, ErrProtocol
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func ParseLink(link string) (ClientConfig, string, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "ss" || u.User == nil {
		return ClientConfig{}, "", ErrProtocol
	}
	psk, err := ParsePSK(u.User.Username())
	if err != nil {
		return ClientConfig{}, "", err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return ClientConfig{}, "", ErrProtocol
	}
	cfg := ClientConfig{PSK: psk, Host: host, Port: port, SNI: u.Query().Get("sni")}
	if s := u.Query().Get("udp"); s != "" {
		if cfg.UDPPorts, err = parsePorts(s); err != nil {
			return ClientConfig{}, "", err
		}
	}
	if s := u.Query().Get("tcp"); s != "" {
		if cfg.AltPorts, err = parsePorts(s); err != nil {
			return ClientConfig{}, "", err
		}
	}
	return cfg, u.Fragment, nil
}
