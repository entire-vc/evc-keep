package rotwire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

type failingSink struct{ err error }

func (f failingSink) Notify(context.Context, string, rotation.IncidentRecord) error { return f.err }

func TestIncidentNotifier_MultiSinkWebhookTelegramAndFailSafe(t *testing.T) {
	c := canary.New()

	var mu sync.Mutex
	var hookReqs []struct {
		auth string
		body string
	}
	hookStatus := http.StatusAccepted
	whSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		hookReqs = append(hookReqs, struct {
			auth string
			body string
		}{auth: r.Header.Get("Authorization"), body: string(raw)})
		status := hookStatus
		mu.Unlock()
		w.WriteHeader(status)
	}))
	defer whSrv.Close()

	var tgReqs []string
	tgPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		tgReqs = append(tgReqs, string(raw))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgPlain.Close()

	whToken := "wh-" + c.Value(0)
	whSink, err := NewWebhookIncidentSink(whSrv.URL+"/incident", whToken, whSrv.Client())
	if err != nil {
		t.Fatalf("NewWebhookIncidentSink: %v", err)
	}
	whSink.now = func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }

	tgToken := "12345:" + c.Value(1)
	tg := notify.NewTelegram(notify.Config{Token: tgToken, ChatID: "-1009", APIBase: tgPlain.URL, Timeout: 2 * time.Second})

	var logBuf bytes.Buffer
	log := obs.New(&logBuf)

	// Include a failing sink carrying a canary error string alongside real sinks;
	// rotation guarantees require Open/Resolve to still deliver, log closed keys only, and return nil.
	notifier := Incident{
		Log: log,
		Sinks: []IncidentSink{
			failingSink{err: errors.New("leaky sink failure " + c.Value(2))},
			whSink,
			TelegramIncidentSink{Telegram: tg},
		},
	}

	carrier1 := uuid.NewString()
	// Also pass a malformed carrier string carrying canary to verify carrier sanitization.
	rec := rotation.IncidentRecord{
		Ref:         rotation.Ref{OrgID: uuid.New(), SecretID: uuid.New()},
		RunID:       uuid.New(),
		Class:       rotation.ClassRollbackUnconfirmed,
		Carriers:    []string{carrier1, "/etc/secret/" + c.Value(3)},
		ForwardOnly: true,
	}

	if err := notifier.Open(context.Background(), rec); err != nil {
		t.Fatalf("Open returned error despite best-effort contract: %v", err)
	}
	if err := notifier.Resolve(context.Background(), rec); err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}

	mu.Lock()
	hookCount := len(hookReqs)
	var firstAuth, req0Body, req1Body string
	if hookCount > 0 {
		firstAuth = hookReqs[0].auth
		req0Body = hookReqs[0].body
	}
	if hookCount > 1 {
		req1Body = hookReqs[1].body
	}
	tgCount := len(tgReqs)
	var tg0Body, tg1Body string
	if tgCount > 0 {
		tg0Body = tgReqs[0]
	}
	if tgCount > 1 {
		tg1Body = tgReqs[1]
	}
	hookStatus = http.StatusInternalServerError
	mu.Unlock()

	if hookCount != 2 {
		t.Fatalf("webhook received %d requests, want 2", hookCount)
	}
	if firstAuth != "Bearer "+whToken {
		t.Fatalf("webhook Authorization header mismatch")
	}

	var p webhookIncidentPayload
	if err := json.Unmarshal([]byte(req0Body), &p); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	if p.Event != "opened" || p.OrgID != rec.Ref.OrgID.String() || p.SecretID != rec.Ref.SecretID.String() ||
		p.RunID != rec.RunID.String() || p.Kind != string(rotation.ClassRollbackUnconfirmed) ||
		p.OccurredAt != "2026-12-13T12:00:00Z" || !p.ForwardOnly ||
		len(p.Carriers) != 2 || p.Carriers[0] != carrier1 || p.Carriers[1] != "invalid" {
		t.Fatalf("unexpected webhook payload: %+v", p)
	}

	if tgCount != 2 {
		t.Fatalf("telegram received %d requests, want 2", tgCount)
	}

	logs := logBuf.String()
	for _, want := range []string{"rotation incident opened", "rotation incident resolved", "incident_delivery_failed"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("logs missing %q: %s", want, logs)
		}
	}
	if strings.Contains(logs, "dropped") {
		t.Fatalf("obs rejected an attribute key: %s", logs)
	}
	for _, surface := range []string{logs, req0Body, req1Body, tg0Body, tg1Body} {
		if c.In(surface) {
			t.Fatalf("canary leaked into output surface: %s", surface)
		}
	}

	// Webhook HTTP 500 error also logs cleanly and never fails Open.
	logBuf.Reset()
	if err := notifier.Open(context.Background(), rec); err != nil {
		t.Fatalf("Open failed when webhook returned 500: %v", err)
	}
	if !strings.Contains(logBuf.String(), "incident_delivery_failed") || c.In(logBuf.String()) {
		t.Fatalf("bad log on 500 delivery failure: %s", logBuf.String())
	}
}

func TestWebhookIncidentSinkRejectsPlainHTTPAndRedirects(t *testing.T) {
	c := canary.New()
	if _, err := NewWebhookIncidentSink("http://hooks.example.test/"+c.Value(0), "", nil); err == nil || c.In(err.Error()) {
		t.Fatalf("accepted plain HTTP or leaked URL: %v", err)
	}

	whSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.test/steal", http.StatusFound)
	}))
	defer whSrv.Close()

	sink, err := NewWebhookIncidentSink(whSrv.URL+"/hook", "tok-"+c.Value(1), whSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Notify(context.Background(), "opened", rotation.IncidentRecord{
		Ref:   rotation.Ref{OrgID: uuid.New(), SecretID: uuid.New()},
		RunID: uuid.New(),
		Class: rotation.ClassDeployFailed,
	})
	if err == nil || c.In(err.Error()) {
		t.Fatalf("redirect not rejected cleanly: %v", err)
	}
}

func TestIncidentWebhookDoesNotForwardBearerOnRedirect(t *testing.T) {
	c := canary.New()
	var forwarded atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/receive" {
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
			return
		}
		forwarded.Store(c.In(r.Header.Get("Authorization")))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := *server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	sink, err := NewWebhookIncidentSink(server.URL+"/receive", c.Value(0), &client)
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Notify(context.Background(), "opened", rotation.IncidentRecord{})
	if forwarded.Load() {
		t.Fatal("Bearer credential forwarded to a redirected endpoint")
	}
	if err == nil || c.In(err.Error()) {
		t.Fatal("redirect must fail with a redacted error")
	}
}
