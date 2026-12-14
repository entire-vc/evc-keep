package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

// ExecService serves the opt-in nonproduction exec version-pair contract.
type ExecService interface {
	PutExecTemplate(context.Context, uuid.UUID, runnerproto.ExecTemplate) error
	SubmitExec(context.Context, deployment.ExecRequest) (deployment.Outcome, error)
	Report(context.Context, uuid.UUID, string) (deployment.Report, error)
}

type execTemplateBody struct {
	Binary    string `json:"binary"`
	SecretEnv string `json:"secret_env"`
}

type execBody struct {
	Secret               string `json:"secret"`
	ExpectedVersionID    string `json:"expected_version_id"`
	ReplacementVersionID string `json:"replacement_version_id"`
	RunnerID             string `json:"runner_id"`
	TemplateID           string `json:"template_id"`
	RequestID            string `json:"request_id"`
	Workspace            string `json:"workspace_id"`
	Project              string `json:"project_id"`
}

func (d *deploymentRoutes) putExecTemplate(w http.ResponseWriter, r *http.Request) {
	deployHeaders(w)
	rid := reqid.FromContext(r.Context())
	if d.exec == nil {
		writeExecError(w, deployment.ErrNotFound, rid)
		return
	}
	p, _ := identity.FromContext(r.Context())
	admin, err := requireOrgAdmin(d.sec.ir, r, p)
	if err != nil {
		writeExecError(w, err, rid)
		return
	}
	if !admin || p.IntegrationProfile != "" {
		writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied", rid)
		return
	}
	var body execTemplateBody
	if decodeInput(w, r, 4096, &body) != nil {
		writeExecError(w, deployment.ErrInvalidArgument, rid)
		return
	}
	t := runnerproto.ExecTemplate{
		ID: r.PathValue("template_id"), Argv: []string{body.Binary},
		SecretEnv: []string{body.SecretEnv}, Network: runnerproto.ExecNetwork{Mode: "none"},
	}
	if err := d.exec.PutExecTemplate(r.Context(), p.OrgID, t); err != nil {
		writeExecError(w, err, rid)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (d *deploymentRoutes) submitExec(w http.ResponseWriter, r *http.Request) {
	deployHeaders(w)
	rid := reqid.FromContext(r.Context())
	if d.exec == nil {
		writeExecError(w, deployment.ErrNotFound, rid)
		return
	}
	p, _ := identity.FromContext(r.Context())
	if p.IntegrationProfile != "" {
		writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied", rid)
		return
	}
	tc := contextFromRequest(r, p)
	var body execBody
	if decodeInput(w, r, 4096, &body) != nil || body.Secret == "" || body.TemplateID == "" {
		writeExecError(w, deployment.ErrInvalidArgument, rid)
		return
	}
	if body.RequestID == "" {
		body.RequestID = rid
	}
	if !reqid.Valid(body.RequestID) {
		writeExecError(w, deployment.ErrInvalidArgument, rid)
		return
	}
	req := deployment.ExecRequest{OrgID: p.OrgID, RequestID: body.RequestID, TemplateID: body.TemplateID, Actor: d.deployActor(p)}
	for _, item := range []struct {
		raw      string
		dst      *uuid.UUID
		optional bool
	}{
		{body.RunnerID, &req.RunnerID, false},
		{body.ExpectedVersionID, &req.VersionID, false},
		{body.ReplacementVersionID, &req.ReplacementVersionID, false},
		{body.Workspace, &tc.Workspace, true},
		{body.Project, &tc.Project, true},
	} {
		if item.optional && item.raw == "" {
			continue
		}
		id, err := uuid.Parse(item.raw)
		if err != nil || id == uuid.Nil {
			writeExecError(w, deployment.ErrInvalidArgument, rid)
			return
		}
		*item.dst = id
	}
	ref, err := catalog.ResolveAuthorized(r.Context(), d.sec.tr, d.sec.ir, tc, body.Secret)
	if err != nil {
		var classified *apperr.Error
		if errors.As(err, &classified) && classified.Class == apperr.ClassSecretNotFound {
			err = deployment.ErrNotFound
		}
		writeExecError(w, err, rid)
		return
	}
	ok, err := d.canDeploy(r.Context(), p, tc, ref.Scope)
	if err != nil {
		writeExecError(w, err, rid)
		return
	}
	if !ok {
		writeExecError(w, deployment.ErrNotFound, rid)
		return
	}
	req.Scope, req.SecretID = ref.Scope, ref.ID
	if _, err := d.exec.SubmitExec(r.Context(), req); err != nil {
		writeExecError(w, err, rid)
		return
	}
	rep, err := d.exec.Report(r.Context(), p.OrgID, req.RequestID)
	if err != nil {
		writeExecError(w, err, rid)
		return
	}
	d.write(w, rid, req.RequestID, "", "", rep)
}

func writeExecError(w http.ResponseWriter, err error, requestID string) {
	switch {
	case errors.Is(err, deployment.ErrInvalidArgument):
		writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "invalid exec request", requestID)
	case errors.Is(err, deployment.ErrConflict):
		writeError(w, http.StatusConflict, apperr.ClassAlreadyExists, "exec request id already used", requestID)
	case errors.Is(err, deployment.ErrNotFound), errors.Is(err, deployment.ErrTemplateUnknown):
		writeError(w, http.StatusNotFound, apperr.ClassNotFound, "exec resource unavailable", requestID)
	default:
		writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "exec service unavailable", requestID)
	}
}
