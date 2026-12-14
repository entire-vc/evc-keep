package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
)

// CarrierRetireService takes a carrier out of management and lists the
// registry with its retired rows. *carriers.Service implements it.
type CarrierRetireService interface {
	Retire(ctx context.Context, in carriers.RetireRequest) (carriers.RetireResult, error)
	ListIncludingRetired(ctx context.Context, org, secret uuid.UUID) ([]carriers.Carrier, error)
}

// CarrierRetireResult is the whole answer of a retire: references and a
// closed state only. No value, no fingerprint, no place of the carrier.
type CarrierRetireResult struct {
	OK        bool   `json:"ok"`
	RequestID string `json:"request_id"`
	CarrierID string `json:"carrier_id"`
	Status    string `json:"status"`
}

// carrierRetireBody is the whole request: an optional idempotency key.
type carrierRetireBody struct {
	RequestID string `json:"request_id"`
}

// decodeOptional is decodeInput for a body that may be absent: an empty
// body is the zero value, anything else must be exactly one known object.
func decodeOptional(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// retireActor is the principal as it is, not a user by assumption: the
// service refuses a non-human on its own, behind the handler's check.
func retireActor(p identity.Principal) audit.Actor {
	actor := audit.Actor{Type: actorType(p.Kind), ID: p.ID.String(), Via: audit.ViaAPI}
	if p.SponsorUserID != nil {
		actor.SponsorID = p.SponsorUserID.String()
	}
	return actor
}

// retire answers POST .../carriers/{carrier_id}/retire. Only a human admin
// in the secret's scope may: an agent, whatever its grants, gets the 404 of
// an absent secret before its body is read, as do a foreign organization, a
// missing right and a carrier that is absent or belongs to another secret.
func (c *carrierRoutes) retire(w http.ResponseWriter, r *http.Request) {
	deployHeaders(w)
	rid := reqid.FromContext(r.Context())
	if p, _ := identity.FromContext(r.Context()); p.Kind != identity.KindUser {
		id, err := uuid.Parse(r.PathValue("secret_id"))
		if err != nil {
			writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "secret_id is not a valid id", rid)
			return
		}
		writeAppError(w, catalog.NotFoundByID(id), rid)
		return
	}
	id, _, p, ok := secretByID(w, r, c.sec, identity.PermAdoptCarrier)
	if !ok {
		return
	}
	carrierID, err := uuid.Parse(r.PathValue("carrier_id"))
	if err != nil {
		writeAppError(w, catalog.NotFoundByID(id), rid)
		return
	}
	var body carrierRetireBody
	if decodeOptional(w, r, 4096, &body) != nil || (body.RequestID != "" && !reqid.Valid(body.RequestID)) {
		writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "invalid carrier retire request", rid)
		return
	}
	svc, ok := c.svc.(CarrierRetireService)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "carrier service unavailable", rid)
		return
	}
	requestID := body.RequestID
	if requestID == "" {
		requestID = rid
	}
	res, err := svc.Retire(r.Context(), carriers.RetireRequest{OrgID: p.OrgID, SecretID: id, CarrierID: carrierID, RequestID: requestID, Actor: retireActor(p)})
	switch {
	case err == nil:
	case errors.Is(err, carriers.ErrNotFound):
		writeAppError(w, catalog.NotFoundByID(id), rid)
		return
	case errors.Is(err, carriers.ErrApprovalRequired):
		writeError(w, http.StatusForbidden, apperr.ClassApprovalRequired, "carrier retire waits for approval by another admin", rid)
		return
	case errors.Is(err, carriers.ErrApprovalRefused):
		writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "carrier retire approval refused", rid)
		return
	case errors.Is(err, carriers.ErrConflict):
		writeError(w, http.StatusConflict, apperr.ClassAlreadyExists, "carrier retire request id already used", rid)
		return
	default:
		writeError(w, http.StatusInternalServerError, apperr.ClassInternal, "internal error", rid)
		return
	}
	writeJSON(w, http.StatusOK, CarrierRetireResult{OK: true, RequestID: requestID, CarrierID: res.CarrierID.String(), Status: string(res.State)})
}
