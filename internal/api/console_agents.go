package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/metatext"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const consoleAgentsPath = "/console/agents"
const consoleAgentsPageSize = 30

var consoleAgentGrants = [...]identity.Permission{
	identity.PermRotate, identity.PermCreateRef, identity.PermAdoptCarrier,
}

type consoleAgent struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Sponsor uuid.UUID `json:"sponsor_id" db:"sponsor_user_id"`
	Status  string    `json:"status"`
}

type consoleAgentsView struct {
	Agents                   []consoleAgent `json:"agents"`
	Page                     int            `json:"page"`
	HasMore                  bool           `json:"has_more"`
	CSRF, Search, Prev, Next string         `json:"-"`
}

func (c *consoleRoutes) listAgents(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	query := r.URL.Query()
	search := strings.TrimSpace(query.Get("q"))
	page := 1
	var err error
	if raw := query.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
	}
	if err != nil || page < 1 || page > 1000000 || metatext.Validate("search", search, metatext.NameLimit) != nil {
		c.orgFail(w, r, http.StatusBadRequest, "Invalid agent search.")
		return
	}
	if c.credentials.pool == nil {
		c.credentialFailure(w, r, nil)
		return
	}
	rows, err := c.credentials.pool.Query(r.Context(), `SELECT id, name, sponsor_user_id, status FROM agents
		WHERE org_id=$1 AND (strpos(lower(name), lower($2)) > 0 OR id::text = $2 OR $2='')
		ORDER BY lower(name), id LIMIT $3 OFFSET $4`, v.Principal.OrgID, search, consoleAgentsPageSize+1, (page-1)*consoleAgentsPageSize)
	if err != nil {
		c.credentialFailure(w, r, err)
		return
	}
	agents, err := pgx.CollectRows(rows, pgx.RowToStructByName[consoleAgent])
	if err != nil {
		c.credentialFailure(w, r, err)
		return
	}
	view := consoleAgentsView{Agents: agents, Page: page, CSRF: v.CSRF, Search: search}
	pageLink := func(n int) string {
		return consoleAgentsPath + "?" + url.Values{"page": {strconv.Itoa(n)}, "q": {search}}.Encode()
	}
	if page > 1 {
		view.Prev = pageLink(page - 1)
	}
	if len(agents) > consoleAgentsPageSize {
		view.Agents, view.HasMore, view.Next = agents[:consoleAgentsPageSize], true, pageLink(page+1)
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, view)
		return
	}
	c.render(w, http.StatusOK, "agents", view)
}

func (c *consoleRoutes) createAgent(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	var input struct {
		Name string `json:"name"`
	}
	form, ok := c.orgInput(w, r, v.Session, &input, "name")
	if !ok {
		return
	}
	if form != nil {
		input.Name = form.Get("name")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || metatext.Validate("name", name, metatext.NameLimit) != nil {
		c.orgFail(w, r, http.StatusBadRequest, "Enter a valid agent name.")
		return
	}
	var agent tenancy.Agent
	ok = c.credentialMutation(w, r, v, func(ctx context.Context, tx pgx.Tx) (audit.Record, *audit.Record, error) {
		var err error
		agent, err = tenancy.New(c.credentials.pool).CreateAgentTx(ctx, tx, v.Principal.OrgID, v.Principal.ID, name)
		return consoleAgentAudit(audit.ActionAgentProvision, agent.ID, "sponsor_id="+v.Principal.ID.String()), nil, err
	})
	if !ok {
		return
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusCreated, consoleAgent{ID: agent.ID, Name: agent.Name, Sponsor: agent.SponsorUserID, Status: agent.Status})
		return
	}
	http.Redirect(w, r, consoleAgentURL(agent.ID), http.StatusSeeOther)
}

type consoleAgentToken struct {
	ID        uuid.UUID  `json:"id"`
	Scope     string     `json:"scope"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type consoleAgentGrant struct {
	Permission identity.Permission `json:"permission"`
	Enabled    bool                `json:"enabled"`
}

type consoleAgentView struct {
	Agent           consoleAgent        `json:"agent"`
	Tokens          []consoleAgentToken `json:"tokens"`
	Grants          []consoleAgentGrant `json:"grants"`
	CanManageGrants bool                `json:"can_manage_grants"`
	CanIssue        bool                `json:"can_issue"`
	CSRF            string              `json:"-"`
}

func (c *consoleRoutes) agentPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	agentID, ok := c.consoleCredentialID(w, r, "agent_id")
	if !ok {
		return
	}
	if c.credentials.pool == nil {
		c.credentialFailure(w, r, nil)
		return
	}
	ctx, org := r.Context(), v.Principal.OrgID
	view := consoleAgentView{CSRF: v.CSRF}
	var profile string
	err := c.credentials.pool.QueryRow(ctx, `SELECT id, name, sponsor_user_id, status, integration_profile FROM agents
		WHERE org_id=$1 AND id=$2`, org, agentID).Scan(&view.Agent.ID, &view.Agent.Name, &view.Agent.Sponsor, &view.Agent.Status, &profile)
	if err != nil {
		c.credentialFailure(w, r, err)
		return
	}
	view.CanManageGrants = profile == ""
	view.CanIssue = view.Agent.Sponsor == v.Principal.ID && view.Agent.Status == "active" && view.CanManageGrants
	if view.CanManageGrants {
		grants, err := c.ir.AgentExplicitGrants(ctx, org, agentID)
		if err != nil {
			c.credentialFailure(w, r, err)
			return
		}
		for _, perm := range consoleAgentGrants {
			view.Grants = append(view.Grants, consoleAgentGrant{Permission: perm, Enabled: grants[perm]})
		}
	}
	rows, err := c.credentials.pool.Query(ctx, `SELECT id, scope, expires_at, revoked_at, created_at FROM tokens
		WHERE org_id=$1 AND principal_id=$2 AND kind='a' ORDER BY created_at DESC, id DESC`, org, agentID)
	if err != nil {
		c.credentialFailure(w, r, err)
		return
	}
	view.Tokens, err = pgx.CollectRows(rows, pgx.RowToStructByName[consoleAgentToken])
	if err != nil {
		c.credentialFailure(w, r, err)
		return
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, view)
		return
	}
	c.render(w, http.StatusOK, "agent", view)
}

func (c *consoleRoutes) changeAgentGrant(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	agentID, ok := c.consoleCredentialID(w, r, "agent_id")
	if !ok {
		return
	}
	var input struct {
		Permission identity.Permission `json:"permission"`
		Enabled    *bool               `json:"enabled"`
	}
	form, ok := c.orgInput(w, r, v.Session, &input, "permission", "enabled")
	if !ok {
		return
	}
	if form != nil {
		input.Permission = identity.Permission(form.Get("permission"))
		input.Enabled = consoleBool(form.Get("enabled"))
	}
	// The closed allowlist is shared with the UI. New permissions must never
	// become agent-grantable by default.
	if !consoleAgentGrantAllowed(input.Permission) || input.Enabled == nil {
		c.orgFail(w, r, http.StatusBadRequest, "Choose rotate, create_ref or adopt_carrier and a grant action.")
		return
	}
	ok = c.credentialMutation(w, r, v, func(ctx context.Context, tx pgx.Tx) (audit.Record, *audit.Record, error) {
		org := v.Principal.OrgID
		if err := tx.QueryRow(ctx, `SELECT id FROM agents WHERE org_id=$1 AND id=$2 AND integration_profile='' FOR UPDATE`, org, agentID).Scan(&agentID); err != nil {
			return audit.Record{}, nil, err
		}
		action := audit.ActionAgentRevoke
		var err error
		if *input.Enabled {
			action = audit.ActionAgentGrant
			_, err = tx.Exec(ctx, `INSERT INTO agent_grants (id, org_id, agent_id, permission) VALUES ($1,$2,$3,$4)
				ON CONFLICT (agent_id, permission) DO NOTHING`, uuid.New(), org, agentID, input.Permission)
		} else {
			_, err = tx.Exec(ctx, `DELETE FROM agent_grants WHERE org_id=$1 AND agent_id=$2 AND permission=$3`, org, agentID, input.Permission)
		}
		return consoleAgentAudit(action, agentID, "permission="+string(input.Permission)), nil, err
	})
	if ok {
		consoleAgentChanged(w, r, agentID)
	}
}

func consoleAgentGrantAllowed(permission identity.Permission) bool {
	for _, grant := range consoleAgentGrants {
		if grant == permission {
			return true
		}
	}
	return false
}

func (c *consoleRoutes) issueAgentBearer(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	agentID, ok := c.consoleCredentialID(w, r, "agent_id")
	if !ok {
		return
	}
	var input struct {
		TTLHours int `json:"ttl_hours"`
	}
	form, ok := c.orgInput(w, r, v.Session, &input, "ttl_hours")
	if !ok {
		return
	}
	if form != nil {
		input.TTLHours, _ = strconv.Atoi(form.Get("ttl_hours"))
	}
	if input.TTLHours < 1 || input.TTLHours > 720 {
		c.orgFail(w, r, http.StatusBadRequest, "Token lifetime must be between 1 and 720 hours.")
		return
	}
	var issued identity.IssueResult
	expires := c.now().UTC().Add(time.Duration(input.TTLHours) * time.Hour)
	ok = c.credentialMutation(w, r, v, func(ctx context.Context, tx pgx.Tx) (audit.Record, *audit.Record, error) {
		p := v.Principal
		var sponsor uuid.UUID
		// Preserve the existing sponsor-only issuance boundary and the
		// distinct credentials issued by integration connections.
		if err := tx.QueryRow(ctx, `SELECT sponsor_user_id FROM agents WHERE org_id=$1 AND id=$2
			AND sponsor_user_id=$3 AND status='active' AND integration_profile='' FOR SHARE`,
			p.OrgID, agentID, p.ID).Scan(&sponsor); err != nil {
			return audit.Record{}, nil, err
		}
		var err error
		issued, err = c.ir.IssueTx(ctx, tx, identity.IssueParams{
			OrgID: p.OrgID, Kind: identity.KindAgent, PrincipalID: agentID, Scope: p.Scope, ExpiresAt: &expires,
		})
		return consoleAgentAudit(audit.ActionTokenIssue, agentID, "token_id="+issued.TokenID.String()), nil, err
	})
	if ok {
		res := issued.Response()
		c.credentialResponse(w, r, consoleCredentialView{
			Title: "Agent bearer token", CSRF: v.CSRF, Back: consoleAgentURL(agentID), Expires: expires.Format(time.RFC1123),
		}, res, res.WireJSON)
	}
}

func (c *consoleRoutes) revokeAgentBearer(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	agentID, ok := c.consoleCredentialID(w, r, "agent_id")
	if !ok {
		return
	}
	tokenID, ok := c.consoleCredentialID(w, r, "token_id")
	if !ok {
		return
	}
	if _, ok := c.orgInput(w, r, v.Session, new(struct{})); !ok {
		return
	}
	ok = c.credentialMutation(w, r, v, func(ctx context.Context, tx pgx.Tx) (audit.Record, *audit.Record, error) {
		related, err := c.ir.RevokeConsoleAgentTokenTx(ctx, tx, v.Principal, agentID, tokenID)
		return consoleAgentAudit(audit.ActionTokenRevoke, agentID, "token_id="+tokenID.String()), related, err
	})
	if ok {
		consoleAgentChanged(w, r, agentID)
	}
}

func (c *consoleRoutes) consoleCredentialID(w http.ResponseWriter, r *http.Request, field string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(field))
	if err != nil || id == uuid.Nil {
		c.orgFail(w, r, http.StatusNotFound, "Not found.")
		return uuid.Nil, false
	}
	return id, true
}

func consoleAgentURL(id uuid.UUID) string {
	return consoleAgentsPath + "/" + id.String()
}

func consoleAgentChanged(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	if orgJSON(r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, consoleAgentURL(id), http.StatusSeeOther)
}

func consoleAgentAudit(action audit.Action, id uuid.UUID, detail string) audit.Record {
	return audit.Record{Action: action, Intent: audit.Intent{Reason: fmt.Sprintf("agent_id=%s %s", id, detail)}}
}

func consoleBool(raw string) *bool {
	switch raw {
	case "true", "false":
		value := raw == "true"
		return &value
	default:
		return nil
	}
}
