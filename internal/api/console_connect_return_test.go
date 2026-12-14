package api

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBBDeviceConnectReturn(t *testing.T) {
	c := &consoleRoutes{secure: true}
	for _, code := range []string{"BCDF-GHJK", "https://foreign.example/?evil=yes#fragment", strings.Repeat("A", 64)} {
		w := httptest.NewRecorder()
		c.rememberConnectReturn(w, code)
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatal("valid user code was not remembered")
		}
		ck := cookies[0]
		if !ck.HttpOnly || !ck.Secure || ck.Path != consolePath || ck.MaxAge != 600 {
			t.Fatal("unsafe return cookie")
		}
		destination := returnPath(ck.Value)
		u, err := url.Parse(destination)
		if err != nil || u.IsAbs() || u.Host != "" || u.Path != "/console/connect" || u.Query().Get("code") != code || len(u.Query()) != 1 || u.Fragment != "" {
			t.Fatal("return escaped the fixed connect destination")
		}
	}
	for _, code := range []string{"", "a\nb", "a b", strings.Repeat("A", 65), string([]byte{0xff})} {
		w := httptest.NewRecorder()
		c.rememberConnectReturn(w, code)
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("invalid code was remembered")
		}
		value := connectReturnPrefix + base64.RawURLEncoding.EncodeToString([]byte(code))
		if got := returnPath(value); got != consoleApprovalList {
			t.Fatal("invalid cookie became a connect return")
		}
	}
	for _, value := range []string{"connect.", "connect.%%%", "//foreign.example", strings.Repeat("x", 200)} {
		if returnPath(value) != consoleApprovalList {
			t.Fatal("untrusted cookie changed the landing path")
		}
	}
}
