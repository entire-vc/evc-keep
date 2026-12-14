package api

import (
	"net/http"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/google/uuid"
)

// RotationMetadata is the closed, read-only rotation result. Internal run
// state, timestamps, incident details and provider errors never reach it.
type RotationMetadata struct {
	OK          bool            `json:"ok"`
	RequestID   string          `json:"request_id"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	Version     string          `json:"version,omitempty"`
	ErrorClass  string          `json:"error_class,omitempty"`
	Carriers    []RotateCarrier `json:"carriers"`
	Approval    *RotateApproval `json:"approval,omitempty"`
}

type RotationList struct {
	Items []RotationMetadata `json:"items"`
}

func (ro *rotateRoutes) history(w http.ResponseWriter, r *http.Request) {
	deployHeaders(w)
	rid := reqid.FromContext(r.Context())
	// This read has no client-selected fields, pagination or value input.
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "rotation history request invalid", rid)
		return
	}
	id, p, ok := ro.historySecret(w, r)
	if !ok {
		return
	}
	if ro.svc == nil {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, rotateMessage("service unavailable"), rid)
		return
	}
	runs, _, err := ro.runs.List(r.Context(), p.OrgID, id, 20, 0)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, rotateMessage("service unavailable"), rid)
		return
	}
	out := RotationList{Items: make([]RotationMetadata, 0, len(runs))}
	for _, run := range runs {
		rep, err := ro.svc.Report(r.Context(), rotation.Ref{OrgID: p.OrgID, SecretID: id}, run.ID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, rotateMessage("service unavailable"), rid)
			return
		}
		item := RotationMetadata{OK: rep.Done, RequestID: run.ID.String(), Carriers: []RotateCarrier{}, Approval: ro.approval(rep.Approval)}
		if rep.Done {
			item.Version, item.Fingerprint = rep.Version, rep.Fingerprint
		}
		if rep.Failed && !rep.Settling {
			item.ErrorClass = rotateClass(rep.Class)
		}
		for _, carrier := range rep.Carriers {
			item.Carriers = append(item.Carriers, RotateCarrier{CarrierID: carrier.CarrierID, Phase: carrier.Phase, State: carrier.State})
		}
		out.Items = append(out.Items, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (ro *rotateRoutes) historySecret(w http.ResponseWriter, r *http.Request) (uuid.UUID, identity.Principal, bool) {
	p, _ := identity.FromContext(r.Context())
	rid := reqid.FromContext(r.Context())
	id, err := uuid.Parse(r.PathValue("secret_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "secret_id is not a valid id", rid)
		return uuid.Nil, p, false
	}
	tc := contextFromRequest(r, p)
	found, err := ro.sec.cat.MetaInOrg(r.Context(), p.OrgID, id)
	if err != nil {
		writeAppError(w, err, rid)
		return uuid.Nil, p, false
	}
	scoped, err := catalog.ScopeContains(r.Context(), ro.sec.ir, p.OrgID, p.Scope, found.Scope)
	if err != nil {
		writeAppError(w, err, rid)
		return uuid.Nil, p, false
	}
	perms, err := catalog.PermissionsAt(r.Context(), ro.sec.ir, tc, found.Scope)
	if err != nil {
		writeAppError(w, err, rid)
		return uuid.Nil, p, false
	}
	if !perms[identity.PermReadMetadata] || !scoped {
		writeAppError(w, catalog.NotFoundByID(id), rid)
		return uuid.Nil, p, false
	}
	return id, p, true
}
