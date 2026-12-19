package httpsserver

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 认证 /ping 返回 204 并带 X-PX-Exit-IP 出口 IP 头（旧客户端忽略
// 该头仍兼容）；未认证/错密码伪装 404 且不带头，不暴露端点。
func TestPingExitIPHeader(t *testing.T) {
	nodeUser, nodePass = "node", "secret123"
	sem = make(chan struct{}, 256)
	oldExitIP := *exitIPFlag
	*exitIPFlag = "203.0.113.7"
	defer func() { *exitIPFlag = oldExitIP }()
	enc := func(s string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(s))
	}
	mk := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/ping", nil)
		r.RemoteAddr = "203.0.113.9:12345"
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	if w := mk(enc("node:secret123")); w.Code != http.StatusNoContent {
		t.Fatalf("authed /ping should be 204, got %d", w.Code)
	} else if got := w.Header().Get("X-PX-Exit-IP"); got != "203.0.113.7" {
		t.Fatalf("authed /ping X-PX-Exit-IP = %q, want 203.0.113.7", got)
	}
	if w := mk(""); w.Code != http.StatusNotFound || w.Header().Get("X-PX-Exit-IP") != "" {
		t.Fatalf("unauthed /ping should be decoy 404 without exit IP, got %d", w.Code)
	}
	if w := mk(enc("node:wrong")); w.Code != http.StatusNotFound || w.Header().Get("X-PX-Exit-IP") != "" {
		t.Fatalf("wrong-auth /ping should be decoy 404 without exit IP, got %d", w.Code)
	}
}
