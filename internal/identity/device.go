package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const deviceProfile = "bb-plugin"

type DeviceService struct {
	r      *Repo
	issuer BBPluginTokenIssuer
}

func NewDeviceService(r *Repo) *DeviceService {
	i, _ := any(r).(BBPluginTokenIssuer)
	return &DeviceService{r: r, issuer: i}
}

type DeviceStart struct {
	DeviceCode, UserCode Token
}

// WireJSON is the one start-response boundary for the two generated codes.
func (s DeviceStart) WireJSON(uri string) ([]byte, error) {
	return json.Marshal(struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URI        string `json:"verification_uri"`
		Complete   string `json:"verification_uri_complete"`
		Expires    int    `json:"expires_in"`
		Interval   int    `json:"interval"`
	}{Reveal(s.DeviceCode), Reveal(s.UserCode), uri, uri + "?code=" + Reveal(s.UserCode), 600, 5})
}

func validDeviceLabel(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > 64 {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Cs, unicode.Co, unicode.Zl, unicode.Zp) || (unicode.Is(unicode.Zs, c) && c != ' ') {
			return false
		}
	}
	return true
}

func deviceHash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func (s *DeviceService) Start(ctx context.Context, client, label string, reconnect uuid.UUID) (DeviceStart, error) {
	if client != deviceProfile || !validDeviceLabel(label) {
		return DeviceStart{}, ErrDeviceDenied
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return DeviceStart{}, ErrDeviceUnavailable
	}
	d := base64.RawURLEncoding.EncodeToString(raw[:])
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var human [9]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return DeviceStart{}, ErrDeviceUnavailable
	}
	for i := range human {
		human[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	human[4] = '-'
	u := string(human[:])
	_, err := s.r.db.Exec(ctx, `INSERT INTO device_requests (id, principal_id, device_hash, user_hash, client, label, profile, expires_at, reconnect_connection_id)
		VALUES ($1,$2,$3,$4,$5,$6,$5,clock_timestamp()+interval '600 seconds',$7)`, uuid.New(), uuid.New(), deviceHash(d), deviceHash(u), client, label, optionalUUID(reconnect))
	if err != nil {
		return DeviceStart{}, ErrDeviceUnavailable
	}
	return DeviceStart{NewToken(d), NewToken(u)}, nil
}

type deviceRow struct {
	id, principal, org, sponsor                uuid.UUID
	reconnect                                  *uuid.UUID
	deviceHash                                 []byte
	client, label, profile, state, scope, role string
	confirmed                                  []byte
	expires, next                              time.Time
	interval                                   int
	expired, early                             bool
}

func loadDevice(ctx context.Context, tx pgx.Tx, column string, hash []byte) (d deviceRow, err error) {
	// column is selected only by the two internal callers, never from input.
	err = tx.QueryRow(ctx, `SELECT id,principal_id,device_hash,client,label,profile,state,expires_at,next_poll_at,poll_interval,
		COALESCE(org_id,'00000000-0000-0000-0000-000000000000'),COALESCE(sponsor_id,'00000000-0000-0000-0000-000000000000'),
		COALESCE(scope,''),COALESCE(sponsor_role,''),confirmation_hash,expires_at<=clock_timestamp(),next_poll_at>clock_timestamp(),reconnect_connection_id FROM device_requests WHERE `+column+`=$1 FOR UPDATE`, hash).
		Scan(&d.id, &d.principal, &d.deviceHash, &d.client, &d.label, &d.profile, &d.state, &d.expires, &d.next, &d.interval, &d.org, &d.sponsor, &d.scope, &d.role, &d.confirmed, &d.expired, &d.early, &d.reconnect)
	return
}

func (d deviceRow) digest(org, sponsor uuid.UUID, scope string) []byte {
	// Field order is fixed; the client never supplies the principal or profile.
	b, _ := json.Marshal(struct {
		DeviceHash string     `json:"device_code_hash"`
		Principal  uuid.UUID  `json:"principal_id"`
		Org        uuid.UUID  `json:"org_id"`
		Scope      string     `json:"scope"`
		Profile    string     `json:"profile"`
		Sponsor    uuid.UUID  `json:"sponsor_id"`
		Supersedes *uuid.UUID `json:"supersedes_connection_id,omitempty"`
	}{hex.EncodeToString(d.deviceHash), d.principal, org, scope, d.profile, sponsor, d.reconnect})
	return deviceHash(string(b))
}

func deviceHuman(s Session) bool { return s.Principal.Kind == KindUser && s.AAL == AAL2 }

// deviceRole locks both the live human and exact membership until commit.
// Removing/downgrading the sponsor cannot race issuance after this check.
func deviceRole(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, scope string) (string, error) {
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND org_id=$2 AND status='active' FOR SHARE`, user, org).Scan(&id); err != nil {
		return "", ErrDeviceDenied
	}
	if scope == "user:"+user.String() {
		return string(RoleAdmin), nil
	}
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM memberships WHERE org_id=$1 AND user_id=$2 AND scope=$3 FOR SHARE`, org, user, scope).Scan(&role)
	if err != nil || !PermissionsForRole(Role(role))[PermReadMetadata] {
		return "", ErrDeviceDenied
	}
	return role, nil
}

func (s *DeviceService) DescribeConnect(ctx context.Context, session Session, code string) (DeviceConnectView, error) {
	if !deviceHuman(session) {
		return DeviceConnectView{}, ErrDeviceDenied
	}
	tx, err := s.r.db.Begin(ctx)
	if err != nil {
		return DeviceConnectView{}, ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d, err := loadDevice(ctx, tx, "user_hash", deviceHash(code))
	if err != nil || d.expired || d.state == "consumed" {
		return DeviceConnectView{}, ErrDeviceUnavailable
	}
	p := session.Principal
	if _, err = deviceRole(ctx, tx, p.OrgID, p.ID, "user:"+p.ID.String()); err != nil {
		return DeviceConnectView{}, ErrDeviceDenied
	}
	rows, err := tx.Query(ctx, `SELECT scope FROM memberships WHERE org_id=$1 AND user_id=$2 ORDER BY scope`, p.OrgID, p.ID)
	if err != nil {
		return DeviceConnectView{}, ErrDeviceUnavailable
	}
	scopes := []string{"user:" + p.ID.String()}
	for rows.Next() {
		var scope string
		if err = rows.Scan(&scope); err != nil {
			rows.Close()
			return DeviceConnectView{}, ErrDeviceUnavailable
		}
		scopes = append(scopes, scope)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return DeviceConnectView{}, ErrDeviceUnavailable
	}
	if d.reconnect != nil && d.state == "pending" {
		if _, err := reconnectPrior(ctx, tx, p.OrgID, p.ID, *d.reconnect, false); err != nil {
			return DeviceConnectView{}, err
		}
	}
	v := DeviceConnectView{SupersedesConnectionID: d.reconnect, RequestID: d.id, Client: d.client, Label: d.label, Profile: d.profile, State: d.state, ExpiresAt: d.expires}
	for _, scope := range scopes {
		if _, err := deviceRole(ctx, tx, p.OrgID, p.ID, scope); err == nil {
			v.Choices = append(v.Choices, DeviceConnectChoice{p.OrgID, scope, hex.EncodeToString(d.digest(p.OrgID, p.ID, scope))})
		}
	}
	return v, nil
}

func (s *DeviceService) DecideConnect(ctx context.Context, session Session, choice DeviceConnectDecision) error {
	if !deviceHuman(session) || (choice.Decision != "approve" && choice.Decision != "deny") {
		return ErrDeviceDenied
	}
	tx, err := s.r.db.Begin(ctx)
	if err != nil {
		return ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d, err := loadDevice(ctx, tx, "user_hash", deviceHash(choice.UserCode))
	if err != nil || d.id != choice.RequestID || d.expired {
		return ErrDeviceUnavailable
	}
	if d.state != "pending" {
		return ErrDeviceDecided
	}
	p := session.Principal
	if p.OrgID != choice.OrgID || d.client != deviceProfile || d.profile != deviceProfile {
		return ErrDeviceDenied
	}
	if choice.SupersedesConnectionID != uuid.Nil && (d.reconnect == nil || choice.SupersedesConnectionID != *d.reconnect) ||
		choice.SupersedesConnectionID == uuid.Nil && d.reconnect != nil {
		return ErrDeviceDenied
	}
	if err := lockIntegrationOrg(ctx, tx, p.OrgID); err != nil {
		return ErrDeviceUnavailable
	}
	role, err := deviceRole(ctx, tx, p.OrgID, p.ID, choice.Scope)
	if err != nil {
		return ErrDeviceDenied
	}
	if d.reconnect != nil {
		if _, err := reconnectPrior(ctx, tx, p.OrgID, p.ID, *d.reconnect, false); err != nil {
			return err
		}
	}
	want := d.digest(p.OrgID, p.ID, choice.Scope)
	got, err := hex.DecodeString(choice.ConfirmationHash)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrDeviceDenied
	}
	state := "approved"
	if choice.Decision == "deny" {
		state = "denied"
	}
	_, err = tx.Exec(ctx, `UPDATE device_requests SET state=$2,org_id=$3,sponsor_id=$4,scope=$5,sponsor_role=$6,confirmation_hash=$7 WHERE id=$1`, d.id, state, p.OrgID, p.ID, choice.Scope, role, want)
	if err != nil {
		return ErrDeviceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrDeviceUnavailable
	}
	return nil
}

type DevicePoll struct {
	Status               string
	org                  uuid.UUID
	connection, revision uuid.UUID
	issued               IssueResult
}

// WireJSON is called only after Poll has committed the consume transaction.
func (p DevicePoll) WireJSON() ([]byte, error) {
	if p.Status != "approved" {
		return json.Marshal(struct {
			Status string `json:"status"`
		}{p.Status})
	}
	return json.Marshal(struct {
		Status     string     `json:"status"`
		Token      string     `json:"token"`
		Org        uuid.UUID  `json:"org_id"`
		Scope      string     `json:"scope"`
		Profile    string     `json:"profile"`
		Expires    *time.Time `json:"expires_at"`
		Connection uuid.UUID  `json:"connection_id"`
		Revision   uuid.UUID  `json:"revision"`
	}{p.Status, Reveal(p.issued.Token), p.org, p.issued.Scope, deviceProfile, p.issued.ExpiresAt, p.connection, p.revision})
}

func roleRank(role string) int {
	switch Role(role) {
	case RoleAdmin:
		return 3
	case RoleMember:
		return 2
	case RoleViewer:
		return 1
	}
	return 0
}

func deviceIssued(issued IssueResult, scope string) bool {
	if issued.ExpiresAt == nil {
		return false
	}
	// The issuer sets expiration before Issue records CreatedAt.
	ttl := issued.ExpiresAt.Sub(issued.CreatedAt)
	return issued.Kind == KindAgent && issued.Scope == scope && !issued.Token.IsZero() && ttl <= 90*24*time.Hour && ttl >= 90*24*time.Hour-time.Second
}

func (s *DeviceService) Poll(ctx context.Context, code string) (DevicePoll, error) {
	tx, err := s.r.db.Begin(ctx)
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d, err := loadDevice(ctx, tx, "device_hash", deviceHash(code))
	if err == pgx.ErrNoRows {
		return DevicePoll{Status: "expired_token"}, nil
	}
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	if d.expired || d.state == "consumed" {
		return DevicePoll{Status: "expired_token"}, nil
	}
	if d.state == "denied" {
		return DevicePoll{Status: "access_denied"}, nil
	}
	if d.early {
		_, err = tx.Exec(ctx, `UPDATE device_requests SET poll_interval=poll_interval+5,next_poll_at=clock_timestamp()+make_interval(secs=>poll_interval+5) WHERE id=$1`, d.id)
		if err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		if err = tx.Commit(ctx); err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		return DevicePoll{Status: "slow_down"}, nil
	}
	if d.state == "pending" {
		_, err = tx.Exec(ctx, `UPDATE device_requests SET next_poll_at=clock_timestamp()+make_interval(secs=>poll_interval) WHERE id=$1`, d.id)
		if err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		if err = tx.Commit(ctx); err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		return DevicePoll{Status: "authorization_pending"}, nil
	}
	if err := lockIntegrationOrg(ctx, tx, d.org); err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	role, err := deviceRole(ctx, tx, d.org, d.sponsor, d.scope)
	if err != nil || roleRank(role) < roleRank(d.role) || d.client != deviceProfile || d.profile != deviceProfile || subtle.ConstantTimeCompare(d.confirmed, d.digest(d.org, d.sponsor, d.scope)) != 1 {
		return DevicePoll{Status: "access_denied"}, nil
	}
	var prior integrationConnection
	if d.reconnect != nil {
		prior, err = reconnectPrior(ctx, tx, d.org, d.sponsor, *d.reconnect, true)
		if errors.Is(err, ErrDeviceDenied) || errors.Is(err, ErrDeviceDecided) {
			return DevicePoll{Status: "access_denied"}, nil
		}
		if err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
	}
	if s.issuer == nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO agents (id,org_id,sponsor_user_id,name) VALUES ($1,$2,$3,$4)`, d.principal, d.org, d.sponsor, "bb-plugin:"+d.label)
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	issued, err := s.issuer.IssueBBPluginTx(ctx, tx, IssueParams{OrgID: d.org, Kind: KindAgent, PrincipalID: d.principal, Scope: d.scope})
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	if !deviceIssued(issued, d.scope) {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	connection, revision := uuid.New(), uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO integration_connections
		(id,org_id,revision,token_id,sponsor_id,scope,sponsor_role,supersedes_connection_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, connection, d.org, revision, issued.TokenID, d.sponsor, d.scope, d.role, d.reconnect)
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	var revoked *audit.Record
	if prior.token != uuid.Nil {
		tag, err := tx.Exec(ctx, `UPDATE tokens SET revoked_at=clock_timestamp() WHERE id=$1 AND revoked_at IS NULL`, prior.token)
		if err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		if tag.RowsAffected() == 1 {
			actor := Principal{Kind: KindUser, OrgID: d.org, ID: d.sponsor}
			revoked, err = s.r.appendIntegrationRevoked(ctx, tx, prior.token, actor, audit.ViaConsole)
			if err != nil {
				return DevicePoll{}, err
			}
		}
	}
	_, err = tx.Exec(ctx, `UPDATE device_requests SET state='consumed' WHERE id=$1`, d.id)
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	rec, err := s.r.journal.AppendTx(ctx, tx, audit.Record{RequestID: reqid.FromContext(ctx), OrgID: d.org.String(), Scope: d.scope,
		Actor: audit.Actor{Type: audit.ActorUser, ID: d.sponsor.String(), Via: audit.ViaConsole}, Action: audit.ActionTokenIssue, Result: audit.Result{Status: audit.StatusOK}})
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}
	if revoked != nil {
		s.r.journal.LogCommitted(ctx, *revoked)
	}
	s.r.journal.LogCommitted(ctx, rec)
	return DevicePoll{Status: "approved", org: d.org, issued: issued, connection: connection, revision: revision}, nil
}
