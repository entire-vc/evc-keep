//go:build console_browser

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

// Chromium uses real pages, sessions, PostgreSQL and DeviceService. Only the
// vault boundary uses the console package's existing adapter. Deployment
// acceptance with the real vault is recorded separately on the isolated stand.
func TestBBConsoleConnectBrowser(t *testing.T) {
	if os.Getenv("KEEP_DATABASE_URL") == "" {
		t.Fatal("KEEP_DATABASE_URL must name disposable PostgreSQL")
	}
	f := newBBDeviceFixture(t)
	// The client supplies markup through the real start endpoint.
	start := f.do("POST", "/v1/auth/device/start", "", map[string]string{"client": "bb-plugin", "label": `<img src=x onerror="window.connectLabelExecuted=true">`})
	var wire struct {
		Device string `json:"device_code"`
		Code   string `json:"user_code"`
	}
	if start.Code != 200 || json.Unmarshal(start.Body.Bytes(), &wire) != nil || wire.Device == "" || wire.Code == "" {
		t.Fatal("start browser installation")
	}
	approvedDevice, approvedCode := wire.Device, wire.Code
	deniedDevice, deniedCode := f.start()
	expiredDevice, expiredCode, _ := bbConsoleExpired(t, f)
	totp := newFakeTOTP()
	var router http.Handler
	var sawAAL1, sawAAL2 atomic.Bool
	keep := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/console/connect" {
			if ck, err := r.Cookie(consoleCookie); err == nil {
				if s, err := f.ir.LookupSession(r.Context(), ck.Value); err == nil {
					if s.AAL == identity.AAL1 {
						sawAAL1.Store(true)
					}
					if s.AAL == identity.AAL2 {
						sawAAL2.Store(true)
					}
				}
			}
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(keep.Close)
	router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Identity: f.ir, PublicURL: keep.URL, ConsoleTOTP: totp, DeviceConnect: f.svc})
	token := f.mustToken(identity.KindUser, f.human.Principal.ID, "org:"+f.org.ID.String())
	cookieDump := filepath.Join(t.TempDir(), "session")
	screens := os.Getenv("KEEP_CONNECT_SCREENSHOTS")
	if screens == "" {
		screens = t.TempDir()
	}
	in, err := json.Marshal(map[string]string{
		"keep": keep.URL, "token": token, "totp": totp.code, "org": f.org.ID.String(),
		"approvedCode": approvedCode, "deniedCode": deniedCode, "expiredCode": expiredCode,
		"device": approvedDevice, "screens": screens, "cookieDump": cookieDump,
	})
	if err != nil {
		t.Fatal("encode browser fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../scripts/check-bb-device-connect-browser.mjs")
	cmd.Stdin = bytes.NewReader(in)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	runErr := cmd.Run()
	ck, _ := os.ReadFile(cookieDump) //nolint:gosec // G304: test-owned temporary file
	for _, value := range []string{token, approvedDevice, deniedDevice, expiredDevice, string(ck)} {
		if value != "" && canary.Of(value).In(out.String()+stderr.String()+f.logbuf.String()) {
			t.Fatal("browser fixture leaked credential material")
		}
	}
	if runErr != nil {
		t.Fatalf("connect browser failed: %s", strings.TrimSpace(stderr.String()))
	}
	if !strings.Contains(out.String(), "PASS device connect browser") || !sawAAL1.Load() || !sawAAL2.Load() {
		t.Fatal("browser did not traverse AAL1 and AAL2")
	}
	s, err := f.ir.LookupSession(f.ctx, string(ck))
	if err != nil {
		t.Fatal("browser session lookup failed")
	}
	bbConsoleRecoverySession(t, f, s)
	poll := f.poll(approvedDevice, "approved")
	var issued struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(poll.Body.Bytes(), &issued) != nil || issued.Token == "" {
		t.Fatal("browser approval did not issue")
	}
	p, err := f.ir.Authenticate(f.ctx, identity.NewToken(issued.Token))
	if err != nil || p.IntegrationProfile != identity.ProfileBBPlugin || p.Scope != "org:"+f.org.ID.String() {
		t.Fatal("browser approval issued outside selected snapshot")
	}
	f.poll(approvedDevice, "expired_token")
	f.poll(deniedDevice, "access_denied")
	f.poll(expiredDevice, "expired_token")
	if canary.Of(issued.Token).In(out.String() + stderr.String() + f.logbuf.String()) {
		t.Fatal("issued credential leaked")
	}
	t.Log("PASS browser AAL1 -> enrollment -> recovery AAL2; approve once, deny, expiry, repeat; 1440/393 light/dark")
}
