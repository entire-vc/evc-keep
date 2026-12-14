package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestBBPluginDecisionNoLeak(t *testing.T) {
	c := canary.New()
	v := c.Value(1)
	reverse := []byte(v)
	for i, j := 0, len(reverse)-1; i < j; i, j = i+1, j-1 {
		reverse[i], reverse[j] = reverse[j], reverse[i]
	}
	forms := []string{v, hex.EncodeToString([]byte(v)), base64.StdEncoding.EncodeToString([]byte(v)), base64.RawURLEncoding.EncodeToString([]byte(v)), url.QueryEscape(v), string(reverse)}
	for i, planted := range forms {
		if !c.In(planted) {
			t.Fatalf("canary positive control %d failed", i)
		}
	}
	var logs bytes.Buffer
	router := NewRouter(obs.New(&logs), nil, Deps{PublicURL: "https://keep.example.test"})
	for _, form := range forms {
		r := httptest.NewRequest(http.MethodPost, "/console/approvals/0192f0aa-1111-7222-8333-444455556666/decision", strings.NewReader(url.Values{"reason": {form}, "binding": {form}}.Encode()))
		r.Header.Set("Authorization", "Bearer "+form)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code < 300 {
			t.Fatal("unauthenticated decision accepted")
		}
		if c.In(w.Body.String()) || c.In(w.Header().Get("Location")) {
			t.Fatal("credential leaked in decision response")
		}
		for _, values := range w.Header() {
			for _, value := range values {
				if c.In(value) {
					t.Fatal("credential leaked in decision header")
				}
			}
		}
	}
	if logs.Len() == 0 {
		t.Fatal("decision logger was not intercepted")
	}
	if c.In(logs.String()) {
		t.Fatal("credential leaked in decision log")
	}
}
