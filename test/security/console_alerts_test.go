package security

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestConsoleAlertsKeepsChannelCredentialsSealed(t *testing.T) {
	f := newConsole2FAFixture(t)
	seed := f.enrolledFactor(t)
	low := f.login(t, "/console/login/2fa")

	const alertPath = "/console/alerts/channels"
	const webhookPath = alertPath + "/webhook"
	const telegramPath = alertPath + "/telegram"
	detector := canary.New()
	f.sensitive = append(f.sensitive, detector.Value(1), detector.Value(2), detector.Value(3), detector.Value(4), detector.Value(5))
	webhook := url.Values{"destination": {"https://receiver.example.test/" + detector.Value(1)}, "token": {detector.Value(2)}}
	wantConsoleHTTP(t, f.post(t, webhookPath+"/save", low, webhook), http.StatusForbidden, "")
	high := f.raise(t, low, url.Values{"code": {consoleTOTP(t, seed, time.Now())}})
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "[::1]", "[fd00::1]"} {
		bad := url.Values{"destination": {"https://" + host + "/" + detector.Value(1)}, "token": {detector.Value(2)}}
		wantConsoleHTTP(t, f.post(t, webhookPath+"/save", high, bad), http.StatusBadRequest, "")
	}
	wantConsoleHTTP(t, f.post(t, webhookPath+"/test", high, nil), http.StatusConflict, "")
	wantConsoleHTTP(t, f.post(t, webhookPath+"/save", high, webhook), http.StatusSeeOther, "/console/alerts?status=saved")
	telegram := url.Values{"destination": {"@" + strings.ReplaceAll(detector.Value(3), "-", "_")}, "token": {"123:" + detector.Value(4)}}
	f.sensitive = append(f.sensitive, telegram.Get("destination"))
	wantConsoleHTTP(t, f.post(t, telegramPath+"/save", high, telegram), http.StatusSeeOther, "/console/alerts?status=saved")

	page := f.get(t, "/console/alerts", high)
	wantConsoleHTTP(t, page, http.StatusOK, "")
	if strings.Count(page.Body.String(), "Send test") != 2 || strings.Contains(page.Body.String(), "receiver.example.test/"+detector.Value(1)) {
		t.Fatal("configured channels do not show safe test controls")
	}
	channels := f.get(t, alertPath, high)
	wantConsoleHTTP(t, channels, http.StatusOK, "")
	const enabled = `{"channels":[{"kind":"telegram","enabled":true},{"kind":"webhook","enabled":true}]}`
	if strings.TrimSpace(channels.Body.String()) != enabled {
		t.Fatal("channel response differs from the closed metadata projection")
	}

	webhook.Set("token", detector.Value(5))
	wantConsoleHTTP(t, f.post(t, webhookPath+"/save", high, webhook), http.StatusSeeOther, "/console/alerts?status=saved")
	rows, err := f.w.db.Query(f.ctx, `SELECT status, ciphertext, wrapped_dek FROM keep_envelope
		WHERE store_org=$1 AND store_workspace='_keep_alert_channels' AND secret_id='webhook' ORDER BY version`, f.w.org.String())
	if err != nil {
		t.Fatal("load webhook envelope versions")
	}
	defer rows.Close()
	var statuses []string
	for rows.Next() {
		var status string
		var ciphertext, wrapped []byte
		if err := rows.Scan(&status, &ciphertext, &wrapped); err != nil {
			t.Fatal("read sealed webhook version")
		}
		if detector.In(string(ciphertext)) || detector.In(string(wrapped)) ||
			(status == "active" && (len(wrapped) == 0 || len(ciphertext) == 0)) ||
			(status == "erased" && len(wrapped) != 0) {
			t.Fatal("webhook version was stored in plaintext or its retired DEK was kept")
		}
		statuses = append(statuses, status)
	}
	if rows.Err() != nil || len(statuses) != 2 || statuses[0] != "erased" || statuses[1] != "active" {
		t.Fatal("updating the webhook did not retire the previous envelope")
	}
	wantConsoleHTTP(t, f.post(t, webhookPath+"/disable", high, nil), http.StatusSeeOther, "/console/alerts?status=disabled")
	wantConsoleHTTP(t, f.post(t, webhookPath+"/test", high, nil), http.StatusConflict, "")
	if detector.In(f.logs.String()) {
		t.Fatal("server log contains a channel credential")
	}
	t.Log("private and loopback URLs 400; AAL1 save 403; safe GET projections; previous envelope erased")
}
