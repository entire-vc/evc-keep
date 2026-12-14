package api

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultAuditVerifyPerMinute = 2
	defaultAuditVerifyBurst     = 2
	auditVerifyWriteTimeout     = 60 * time.Second
)

// auditRoutes bundles the dependency handleVerify needs. Verify takes the
// pool directly (internal/audit.Verify(ctx, pool, orgID) — see that
// function's own doc), so this route has no repo of its own to wrap it in.
type auditRoutes struct {
	pool   *pgxpool.Pool
	ir     *identity.Repo
	limit  *limiter
	logger *slog.Logger
}

// handleVerify serves GET /orgs/{org_id}/audit/verify: restricted to org
// administrators (PermManageRunners at org scope) and bounded per organization.
func (a *auditRoutes) handleVerify(w http.ResponseWriter, r *http.Request) {
	requestID := reqid.FromContext(r.Context())
	p, _ := identity.FromContext(r.Context())

	if a.ir == nil {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "audit verify unavailable", requestID)
		return
	}
	granted, err := hasPermission(r.Context(), a.ir, p, identity.PermManageRunners)
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	if !granted {
		writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied", requestID)
		return
	}
	if a.limit != nil {
		if allowed, wait := a.limit.take(bucketKey{org: p.OrgID}); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			if a.logger != nil {
				a.logger.Info("http_request",
					"method", r.Method,
					"route", "/orgs/{org_id}/audit/verify",
					"status", http.StatusTooManyRequests,
					"request_id", requestID,
					"error_class", string(apperr.ClassRateLimited),
				)
			}
			writeError(w, http.StatusTooManyRequests, apperr.ClassRateLimited,
				"too many audit verify requests; retry later", requestID)
			return
		}
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(auditVerifyWriteTimeout))

	res, err := audit.Verify(r.Context(), a.pool, p.OrgID.String())
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	writeJSON(w, http.StatusOK, newAuditVerifyResult(res, requestID))
}
