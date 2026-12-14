package api

import (
	"net/http"
	"net/netip"
	"strconv"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/reqid"
)

const (
	defaultAuthPerMinute        = 30
	defaultAuthBurst            = 20
	defaultEnrollPerMinute      = 20
	defaultEnrollBurst          = 10
	defaultEnrollTokenPerMinute = 6
	defaultEnrollTokenBurst     = 3
	defaultIntakePerMinute      = 30
	defaultIntakeBurst          = 15
)

func limitWithDefaults(c CatalogLimit, defPerMinute, defBurst int) CatalogLimit {
	if c.PerMinute <= 0 {
		c.PerMinute = defPerMinute
	}
	if c.Burst <= 0 {
		c.Burst = defBurst
	}
	return c
}

func ipRateLimit(l *limiter, trusted []netip.Prefix, onDenied func(http.ResponseWriter, *http.Request), next http.HandlerFunc) http.HandlerFunc {
	if l == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if allowed, wait := l.take(addrKey(clientAddr(r, trusted))); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			onDenied(w, r)
			return
		}
		next(w, r)
	}
}

func writeRateLimited(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusTooManyRequests, apperr.ClassRateLimited, "rate limited", reqid.FromContext(r.Context()))
}
