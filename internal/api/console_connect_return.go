package api

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const connectReturnPrefix = "connect."

// Only the public human user code survives sign-in. The destination is built
// here, never read as a path/URL from the browser. Reuse the console's bounded,
// HttpOnly return cookie so password, OIDC and second-factor flows all return
// to the same request without carrying a device code or credential.
func validConnectUserCode(code string) bool {
	if code == "" || len(code) > 64 || !utf8.ValidString(code) {
		return false
	}
	for _, r := range code {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func connectReturnPath(value string) (string, bool) {
	if !strings.HasPrefix(value, connectReturnPrefix) || len(value) > len(connectReturnPrefix)+86 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(value, connectReturnPrefix))
	if err != nil || !validConnectUserCode(string(raw)) {
		return "", false
	}
	return "/console/connect?code=" + url.QueryEscape(string(raw)), true
}

func (c *consoleRoutes) rememberConnectReturn(w http.ResponseWriter, code string) {
	if validConnectUserCode(code) {
		c.returnCookie(w, connectReturnPrefix+base64.RawURLEncoding.EncodeToString([]byte(code)), int(consoleReturnTTL/time.Second))
	}
}
