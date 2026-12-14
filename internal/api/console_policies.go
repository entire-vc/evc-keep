package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
)

const consolePoliciesPath = "/console/policies"

// Policies can contain 128 rules of each kind with long target paths. The
// limit also covers form encoding of the JSON shown in the editor.
const consolePolicyBodyLimit = 2 << 20

type consolePolicyView struct {
	deployment.Policy
	Revision   int64  `json:"revision"`
	MaxPerHour int    `json:"max_deploys_per_hour"`
	PolicyJSON string `json:"-"`
	CSRF       string `json:"-"`
	Saved      bool   `json:"-"`
}

type consolePolicyDiff struct {
	PrevRevision   int64    `json:"previous_revision"`
	Revision       int64    `json:"revision"`
	PrevMaxPerHour int      `json:"previous_max_deploys_per_hour"`
	MaxPerHour     int      `json:"max_deploys_per_hour"`
	Added          []string `json:"added"`
	Removed        []string `json:"removed"`
}

func (c *consoleRoutes) getPolicies(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	policy, revision, limit, err := c.policies.GetPolicy(r.Context(), v.Principal.OrgID)
	if err != nil {
		c.policyFailure(w, r, err)
		return
	}
	view := consolePolicyView{
		Policy: policy, Revision: revision, MaxPerHour: limit,
		CSRF: v.CSRF, Saved: r.URL.Query().Get("saved") == "1",
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, view)
		return
	}
	raw, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		c.policyFailure(w, r, err)
		return
	}
	view.PolicyJSON = string(raw)
	c.render(w, http.StatusOK, "policies", view)
}

func (c *consoleRoutes) policyInput(w http.ResponseWriter, r *http.Request, s identity.Session) (deployment.PolicyChange, bool) {
	var input struct {
		deployment.Policy
		ExpectRevision *int64 `json:"expect_revision"`
		MaxPerHour     int    `json:"max_deploys_per_hour"`
	}
	form, ok := c.orgInputLimited(w, r, s, consolePolicyBodyLimit, &input, "expect_revision", "max_deploys_per_hour", "policy")
	if !ok {
		return deployment.PolicyChange{}, false
	}
	if form != nil {
		policy, err := deployment.DecodePolicy([]byte(form.Get("policy")))
		if err != nil {
			c.policyFailure(w, r, err)
			return deployment.PolicyChange{}, false
		}
		input.Policy = policy
		if rev, err := strconv.ParseInt(form.Get("expect_revision"), 10, 64); err == nil {
			input.ExpectRevision = &rev
		}
		input.MaxPerHour, _ = strconv.Atoi(form.Get("max_deploys_per_hour"))
	}
	switch {
	case input.ExpectRevision == nil || *input.ExpectRevision < 0:
		c.orgFail(w, r, http.StatusBadRequest, "Provide the non-negative policy revision as expect_revision.")
	case input.MaxPerHour < 1 || input.MaxPerHour > 1000:
		c.orgFail(w, r, http.StatusBadRequest, "Deployments per hour must be between 1 and 1000.")
	case input.Rules == nil:
		c.orgFail(w, r, http.StatusBadRequest, "Provide rules as an array. Use an empty array to remove all deployment rules.")
	default:
		return deployment.PolicyChange{Policy: input.Policy, MaxPerHour: input.MaxPerHour, ExpectRevision: *input.ExpectRevision}, true
	}
	return deployment.PolicyChange{}, false
}

func (c *consoleRoutes) previewPolicies(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	c.changePolicies(w, r, v, true)
}

func (c *consoleRoutes) savePolicies(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	c.changePolicies(w, r, v, false)
}

func (c *consoleRoutes) changePolicies(w http.ResponseWriter, r *http.Request, v consoleVisit, preview bool) {
	change, ok := c.policyInput(w, r, v.Session)
	if !ok {
		return
	}
	change.DryRun = preview
	res, err := c.policies.SetConsolePolicy(r.Context(), v.Session, change)
	if err != nil {
		c.policyFailure(w, r, err)
		return
	}
	diff := consolePolicyDiff{
		PrevRevision: res.PrevRevision, Revision: res.Revision,
		PrevMaxPerHour: res.PrevMaxPerHour, MaxPerHour: res.MaxPerHour,
		Added: append([]string{}, res.Added...), Removed: append([]string{}, res.Removed...),
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, diff)
		return
	}
	if !preview {
		http.Redirect(w, r, consolePoliciesPath+"?saved=1", http.StatusSeeOther)
		return
	}
	raw, err := json.Marshal(change.Policy)
	if err != nil {
		c.policyFailure(w, r, err)
		return
	}
	c.render(w, http.StatusOK, "policies-preview", struct {
		consolePolicyDiff
		CSRF, PolicyJSON string
	}{diff, v.CSRF, string(raw)})
}

func (c *consoleRoutes) policyFailure(w http.ResponseWriter, r *http.Request, err error) {
	var invalid *deployment.PolicyError
	switch {
	case errors.Is(err, deployment.ErrRevisionMismatch):
		c.orgFail(w, r, http.StatusConflict, "The deployment policy changed. Reload the policy and review your changes again.")
	case errors.Is(err, identity.ErrConsoleOrgAdmin):
		c.orgFail(w, r, http.StatusForbidden, "Organization administrator access is required.")
	case errors.As(err, &invalid):
		// PolicyError contains fixed text and field indexes only.
		c.orgFail(w, r, http.StatusBadRequest, invalid.Error())
	case errors.Is(err, deployment.ErrInvalidArgument):
		c.orgFail(w, r, http.StatusBadRequest, "Check the deployment policy and try again.")
	default:
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
	}
}
