package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPublicDialAddressBlocksNonPublic(t *testing.T) {
	blocked := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"169.254.169.254:443",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"0.0.0.0:443",
		"224.0.0.1:443",
		"[fe80::1]:443",
		"[fc00::1]:443",
		"[::ffff:127.0.0.1]:443",
		"[::ffff:169.254.169.254]:443",
		"[::ffff:10.0.0.1]:443",
		"not-an-ip:443",
	}
	for _, addr := range blocked {
		if publicDialAddress(addr) {
			t.Fatalf("publicDialAddress(%q) = true, want false", addr)
		}
	}
	if !publicDialAddress("93.184.216.34:443") {
		t.Fatal("publicDialAddress rejected a public unicast IP")
	}
}

func TestDefaultHTTPClientBlocksSSRF(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		issuer string
	}{
		{"loopback_live_server", srv.URL},
		{"metadata_link_local", "https://169.254.169.254"},
		{"rfc1918_10", "https://10.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := uuid.New()
			ps := &providers{m: map[uuid.UUID]Provider{
				org: {Issuer: tc.issuer, ClientID: testClientID},
			}}
			rp := New(Options{Providers: ps, CallbackURL: testCallback})
			tr, ok := rp.s.http.Transport.(*http.Transport)
			if !ok || tr.Proxy != nil {
				t.Fatalf("expected non-proxied *http.Transport when HTTPClient is nil, got %T", rp.s.http.Transport)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, err := rp.Begin(ctx, org)
			if !errors.Is(err, ErrDiscovery) {
				t.Fatalf("Begin(%s) err = %v, want ErrDiscovery", tc.issuer, err)
			}
		})
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("loopback server received %d connections; expected Dialer.Control to block before connect", got)
	}
}
