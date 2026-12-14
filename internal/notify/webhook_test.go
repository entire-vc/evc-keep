package notify

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotifyPublicWebhookPolicy(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]", "[::ffff:10.0.0.1]", "[64:ff9b::a00:1]"} {
		if ValidateWebhookURL("https://"+host+"/hook") == nil {
			t.Errorf("accepted a non-public webhook host %s", host)
		}
	}
	for _, addr := range []string{"127.0.0.1:443", "172.20.0.1:443", "100.64.0.1:443", "[::ffff:192.168.0.1]:443", "[fc00::1]:443"} {
		if publicDialControl("tcp", addr, nil) == nil {
			t.Errorf("allowed a non-public socket address %s", addr)
		}
	}
	if err := ValidateWebhookURL("https://receiver.example/hook"); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		if err := publicDialControl("tcp", addr, nil); err != nil {
			t.Fatal("public address refused", err)
		}
	}
}

func TestNotifyRetries503WithBackoffAndFreshBody(t *testing.T) {
	c := canary.New()
	var calls []time.Time
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, time.Now())
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || string(body) != `{"event":"test"}` || !c.In(r.Header.Get("Authorization")) || c.In(string(body)) {
			t.Error("attempt did not carry exactly the metadata and the authorization header")
		}
		status := http.StatusServiceUnavailable
		if len(calls) == 3 {
			status = http.StatusNoContent
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(c.Value(0)))}, nil
	})}
	if err := PostIncident(context.Background(), client, "https://receiver.example", c.Value(0), []byte(`{"event":"test"}`)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[1].Sub(calls[0]) < 150*time.Millisecond || calls[2].Sub(calls[1]) < 300*time.Millisecond {
		t.Fatalf("unexpected retry schedule: %v", calls)
	}
}

func TestNotifyRetriesTimeoutAndStopsOnBadRequest(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		_ = r.Body.Close()
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
	})}
	if err := PostIncident(context.Background(), client, "https://receiver.example", "", []byte("{}")); err != ErrSend || calls != 2 {
		t.Fatalf("timeout should retry and 400 should stop, got %d attempts", calls)
	}
}
