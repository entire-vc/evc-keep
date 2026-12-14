package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Runner inventory has organization ownership only. A narrower token cannot
// infer a runner's visibility from past deployments or a caller-supplied scope.
type runnerMetadataRoutes struct {
	pool *pgxpool.Pool
	ir   *identity.Repo
}

type runnerMetadataLabels struct {
	Environment *string `json:"environment"`
	Platform    *string `json:"platform"`
}

type runnerMetadata struct {
	ID         uuid.UUID            `json:"id"`
	Name       string               `json:"name"`
	Host       string               `json:"host"`
	Labels     runnerMetadataLabels `json:"labels"`
	Status     string               `json:"status"`
	LastSeenAt *time.Time           `json:"last_seen_at"`
}

type runnerMetadataList struct {
	Items []runnerMetadata `json:"items"`
}

func (s *runnerMetadataRoutes) list(w http.ResponseWriter, r *http.Request) {
	p, _ := identity.FromContext(r.Context())
	requestID := reqid.FromContext(r.Context())
	scoped, err := catalog.ScopeContains(r.Context(), s.ir, p.OrgID, p.Scope, tenancy.Org(p.OrgID))
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	if !scoped {
		writeError(w, http.StatusNotFound, apperr.ClassNotFound, "not found", requestID)
		return
	}
	perms, err := catalog.PermissionsAt(r.Context(), s.ir, contextFromRequest(r, p), tenancy.Org(p.OrgID))
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	if !perms[identity.PermReadMetadata] {
		writeError(w, http.StatusNotFound, apperr.ClassNotFound, "not found", requestID)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT id,host,host_labels,revoked_at
		FROM runners WHERE org_id=$1 ORDER BY id`, p.OrgID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "runner metadata unavailable", requestID)
		return
	}
	defer rows.Close()
	out := runnerMetadataList{Items: make([]runnerMetadata, 0)}
	for rows.Next() {
		var item runnerMetadata
		var labels json.RawMessage
		var revokedAt *time.Time
		if err := rows.Scan(&item.ID, &item.Host, &labels, &revokedAt); err != nil {
			writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "runner metadata unavailable", requestID)
			return
		}
		// Decode into the closed DTO: arbitrary registration labels and all
		// credential/certificate fields stay outside the wire representation.
		if len(labels) > 0 {
			if err := json.Unmarshal(labels, &item.Labels); err != nil {
				writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "runner metadata unavailable", requestID)
				return
			}
		}
		item.Name = item.Host
		// No heartbeat is recorded today. Enrollment and certificate expiry
		// are not evidence of activity; last_seen_at therefore remains null.
		item.Status = "offline"
		if revokedAt != nil {
			item.Status = "revoked"
		}
		out.Items = append(out.Items, item)
	}
	if rows.Err() != nil {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "runner metadata unavailable", requestID)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
