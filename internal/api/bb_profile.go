package api

import (
	"net/http"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
)

// integrationGate covers routes outside routeTable too, including Mesh,
// console and intake capabilities. New routes default to denied. Authentication
// and resource permissions still run on every permitted route.
func integrationGate(ir *identity.Repo, mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, ok := identity.BearerToken(r); ok {
			if p, err := ir.Authenticate(r.Context(), token); err == nil && p.IntegrationProfile != "" {
				_, pattern := mux.Handler(r)
				if !integrationRouteAllowed(p.IntegrationProfile, pattern) {
					writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied", reqid.FromContext(r.Context()))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func integrationRouteAllowed(profile identity.IntegrationProfile, pattern string) bool {
	if profile != identity.ProfileBBPlugin {
		return false
	}
	switch pattern {
	case "GET /healthz", "GET /readyz", "GET /version",
		"GET /orgs/{org_id}/secrets", "GET /orgs/{org_id}/secrets/{secret_id}",
		"GET /orgs/{org_id}/secrets/{secret_id}/versions", "GET /orgs/{org_id}/secrets/{secret_id}/carriers",
		"GET " + readMappingPath, "GET /orgs/{org_id}/runners", "GET /orgs/{org_id}/secrets/{secret_id}/rotations",
		"POST /v1/deployments", "GET /v1/deployments/{request_id}",
		"GET /v1/carriers/verify/{request_id}",
		"POST /orgs/{org_id}/secrets/{secret_id}/carriers/verify", "GET /orgs/{org_id}/secrets/{secret_id}/carriers/verify/{request_id}",
		"DELETE /v1/tokens/self":
		return true
	default:
		return false
	}
}

func integrationTargetAllowed(p identity.Principal, kind string) bool {
	if p.IntegrationProfile != identity.ProfileBBPlugin {
		return p.IntegrationProfile.AllowsCarrierTarget(kind)
	}
	switch runnerproto.TargetKind(kind) {
	case runnerproto.TargetEnvFile, runnerproto.TargetMCPConfig, runnerproto.TargetFile, runnerproto.TargetYAMLScalar:
		return true
	}
	return false
}

// bbDeploymentFieldsAllowed checks the exact JSON names, including fields
// whose values decode to zero. Target.Validate checks the field value syntax.
func bbDeploymentFieldsAllowed(kind string, fields map[string]struct{}) bool {
	for field := range fields {
		switch field {
		case "kind", "path", "mode", "uid", "gid":
			continue
		case "field":
			if kind != string(runnerproto.TargetFile) {
				continue
			}
		}
		return false
	}
	return true
}
