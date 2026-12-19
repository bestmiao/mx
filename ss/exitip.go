package ss

// Server exit-IP self-report (ExitTarget): the authenticated
// client asks, the server answers with the IP its relayed
// traffic leaves from. Same idea as the https node's
// X-PX-Exit-IP /ping header. Detection mirrors the https
// server: an IP-echo service queried directly by the server
// (never through the relay path, so google-only / traffic
// restrictions do not apply), falling back to the local
// public interface address. Cached for an hour.

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var exitIPCache struct {
	sync.Mutex
	ip string
	at time.Time
}

// exitIP returns the server's exit IP, "" when unknown.
func (s *Server) exitIP() string {
	if ip := net.ParseIP(strings.TrimSpace(s.cfg.ExitIP)); ip != nil {
		return ip.String()
	}
	exitIPCache.Lock()
	ip, at := exitIPCache.ip, exitIPCache.at
	exitIPCache.Unlock()
	if ip != "" && time.Since(at) < time.Hour {
		return ip
	}
	fresh := detectExitIP()
	if fresh == "" {
		return ip // stale beats nothing
	}
	exitIPCache.Lock()
	exitIPCache.ip, exitIPCache.at = fresh, time.Now()
	exitIPCache.Unlock()
	return fresh
}

func detectExitIP() string {
	client := &http.Client{Timeout: 4 * time.Second}
	for _, url := range []string{"https://api.ipify.org", "https://api64.ipify.org"} {
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if ip := net.ParseIP(strings.TrimSpace(string(body))); ip != nil {
				return ip.String()
			}
		}
	}
	// No NAT: the interface address facing the internet is the
	// exit IP. Behind NAT (cloud external IP) this is a private
	// address and is rejected, leaving the echo result above.
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || isBlockedIP(addr.IP) {
		return ""
	}
	return addr.IP.String()
}
