package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A list selector is part of the exact field: the API takes it whole, binds
// it into the approval and never treats a neighbouring element as listed.
func TestAdoptAPITakesListSelectorAsExactField(t *testing.T) {
	f := newAdoptAPIFixture(t)
	for _, field := range []string{"agents[0].token", "agents[*].token", "agents[name=].token", "agents[name=a][id=b].token", "agents[name=a/b].token", "agents[name=" + strings.Repeat("v", 65) + "].token"} {
		body := f.body("invalid-selector")
		body["target"].(map[string]any)["field"] = field
		if f.do(http.MethodPost, f.path, f.bearer, body).Code != http.StatusBadRequest {
			t.Fatalf("malformed list selector %q accepted", field)
		}
	}
	if f.count(t, `SELECT count(*) FROM deployment_requests`) != 0 {
		t.Fatal("rejected selector reached admission")
	}
	const field = "agents[name=alpha.1].token"
	body := f.body("selector-field")
	body["target"].(map[string]any)["field"] = field
	rec := f.do(http.MethodPost, f.path, f.bearer, body)
	var out CarrierAdoptionResult
	decodeClosed(t, rec.Body.Bytes(), &out)
	if rec.Code != http.StatusAccepted || out.Status != "approval_required" || out.Approval == nil || out.JobID != "" {
		t.Fatal("an unlisted list element ran without bound human approval")
	}
	a, err := f.repo.GetApproval(f.ctx, f.org.ID, uuid.MustParse(out.Approval.ID))
	if err != nil || !a.Adopt || a.Target.Field != field {
		t.Fatal("approval did not bind the exact selector field")
	}
}
