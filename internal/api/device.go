package api

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
)

func deviceCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/device/start" || r.URL.Path == "/v1/auth/device/poll" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func deviceRoutes(ir *identity.Repo, publicURL string, trusted ...netip.Prefix) []routeEntry {
	deviceLimit := func(l *limiter, next http.HandlerFunc) http.HandlerFunc {
		return ipRateLimit(l, trusted, func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusTooManyRequests, apperr.ClassRateLimited, "rate limited", reqid.FromContext(r.Context()))
		}, next)
	}
	svc := identity.NewDeviceService(ir)
	fail := func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "not ready", reqid.FromContext(r.Context()))
	}
	start := func(w http.ResponseWriter, r *http.Request) {
		id := reqid.FromContext(r.Context())
		var request struct {
			Client    string  `json:"client"`
			Label     string  `json:"label"`
			Reconnect *string `json:"reconnect_connection_id"`
		}
		raw, refused := readBoundedBody(w, r, maxTokenBodyBytes, id)
		if refused != nil {
			return
		}
		if decodeStrict(raw, &request) != nil {
			writeError(w, 400, apperr.ClassInvalidArgument, "invalid device request", id)
			return
		}
		var reconnect uuid.UUID
		if request.Reconnect != nil {
			var ok bool
			reconnect, ok = canonicalID(*request.Reconnect)
			if !ok {
				writeError(w, 400, apperr.ClassInvalidArgument, "invalid device request", id)
				return
			}
		}
		origin, err := url.Parse(publicURL)
		if err != nil || origin.Host == "" || (origin.Scheme != "https" && origin.Scheme != "http") || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" {
			fail(w, r)
			return
		}
		result, err := svc.Start(r.Context(), request.Client, request.Label, reconnect)
		if err == identity.ErrDeviceDenied {
			writeError(w, 400, apperr.ClassInvalidArgument, "invalid device request", id)
			return
		}
		if err != nil {
			fail(w, r)
			return
		}
		wire, err := result.WireJSON(strings.TrimRight(publicURL, "/") + "/console/connect")
		if err != nil {
			fail(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(wire)
	}
	poll := func(w http.ResponseWriter, r *http.Request) {
		id := reqid.FromContext(r.Context())
		var request struct {
			Code string `json:"device_code"`
		}
		raw, refused := readBoundedBody(w, r, maxTokenBodyBytes, id)
		if refused != nil {
			return
		}
		if decodeStrict(raw, &request) != nil || request.Code == "" {
			writeError(w, 400, apperr.ClassInvalidArgument, "invalid device request", id)
			return
		}
		result, err := svc.Poll(r.Context(), request.Code)
		if err != nil {
			fail(w, r)
			return
		}
		wire, err := result.WireJSON()
		if err != nil {
			fail(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(wire)
	}
	self := func(w http.ResponseWriter, r *http.Request) {
		id := reqid.FromContext(r.Context())
		if r.ContentLength != 0 || r.URL.RawQuery != "" {
			writeError(w, 400, apperr.ClassInvalidArgument, "invalid self revoke request", id)
			return
		}
		p, _ := identity.FromContext(r.Context())
		token, _ := identity.BearerToken(r)
		if ir.RevokeSelf(r.Context(), p, token) != nil {
			fail(w, r)
			return
		}
		writeJSON(w, 200, okResult{OK: true, RequestID: id})
	}
	return []routeEntry{
		{Method: "POST", Pattern: "/v1/auth/device/start", Handler: deviceLimit(newLimiter(CatalogLimit{PerMinute: 6, Burst: 3}), start)},
		{Method: "POST", Pattern: "/v1/auth/device/poll", Handler: deviceLimit(newLimiter(CatalogLimit{PerMinute: 60, Burst: 20}), poll)},
		{Method: "DELETE", Pattern: "/v1/tokens/self", Auth: true, Handler: self},
	}
}
