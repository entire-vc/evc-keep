package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOIDCSessionLifecycle(t *testing.T) {
	for _, scheme := range []string{SubjectSchemeOIDC, SubjectSchemeMesh} {
		t.Run(scheme, func(t *testing.T) {
			r, _, p, _ := openSessionFixture(t, KindUser)
			ctx := context.Background()
			cfg := ConsoleOIDC{Issuer: "https://idp.example.test", ClientID: "console", SubjectScheme: scheme, Enabled: true, TokenLogin: false}
			// The Mesh installation check belongs to SetConsoleOIDC; this
			// fixture installs the already-validated host configuration.
			if _, err := r.db.Exec(ctx, `UPDATE organizations SET console_oidc_issuer=$2,console_oidc_client_id=$3,
 console_oidc_subject_scheme=$4,console_oidc_enabled=true,console_token_login=false WHERE id=$1`, p.OrgID, cfg.Issuer, cfg.ClientID, scheme); err != nil {
				t.Fatal("configure organization")
			}
			ref, err := SubjectRef(scheme, cfg.Issuer, "aabbccdd-1234-4567-89ab-123456789abc")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.Exec(ctx, `UPDATE users SET external_ref=$2 WHERE id=$1`, p.ID, ref); err != nil {
				t.Fatal("bind user")
			}
			// OIDC identity has no bearer-token binding.
			p.TokenID = uuid.Nil
			h, s, err := r.OpenOIDCSession(ctx, p.OrgID, p.ID, cfg, ref)
			if err != nil || h == "" || s.AAL != AAL1 || s.Method != "oidc" || s.Principal != p || s.CSRF == "" {
				t.Fatal("OIDC did not open an AAL1 user session")
			}
			got, err := r.LookupSession(ctx, h)
			if err != nil || got != s {
				t.Fatal("OIDC session did not resolve")
			}
			var count int
			if err := r.db.QueryRow(ctx, `SELECT count(*) FROM console_sessions s WHERE s::text LIKE '%'||$1||'%'`, h).Scan(&count); err != nil || count != 0 {
				t.Fatal("OIDC handle stored as plaintext")
			}
			if err := r.db.QueryRow(ctx, `SELECT count(*) FROM console_sessions s WHERE s::text LIKE '%'||$1||'%'`, s.CSRF).Scan(&count); err != nil || count != 1 {
				t.Fatal("plaintext probe has no positive control")
			}
			hash := sha256.Sum256([]byte(h))
			var expires time.Time
			if err := r.db.QueryRow(ctx, `SELECT expires_at FROM console_sessions WHERE id_hash=$1`, hash[:]).Scan(&expires); err != nil {
				t.Fatal("read expiry")
			}
			newH, raised, err := r.RaiseSession(ctx, h, MethodTOTP)
			if err != nil || newH == h || raised.CSRF == s.CSRF || raised.AAL != AAL2 || raised.Method != "oidc" {
				t.Fatal("OIDC second factor did not rotate the session")
			}
			if _, err := r.LookupSession(ctx, h); !errors.Is(err, ErrNoSession) {
				t.Fatal("old OIDC handle still works")
			}
			if got, err := r.LookupSession(ctx, newH); err != nil || got != raised {
				t.Fatal("raised OIDC session did not resolve")
			}
			hash = sha256.Sum256([]byte(newH))
			var raisedExpiry time.Time
			if err := r.db.QueryRow(ctx, `SELECT expires_at FROM console_sessions WHERE id_hash=$1`, hash[:]).Scan(&raisedExpiry); err != nil || !raisedExpiry.Equal(expires) {
				t.Fatal("second factor extended expiry")
			}
			if _, err := r.db.Exec(ctx, `UPDATE organizations SET console_oidc_enabled=false,console_token_login=true WHERE id=$1`, p.OrgID); err != nil {
				t.Fatal("disable OIDC")
			}
			if _, err := r.LookupSession(ctx, newH); !errors.Is(err, ErrNoSession) {
				t.Fatal("disabled OIDC session still works")
			}
		})
	}
}

func TestOIDCSessionRefusesChangedBinding(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"disabled", `UPDATE organizations SET console_oidc_enabled=false,console_token_login=true WHERE id=$1`},
		{"issuer", `UPDATE organizations SET console_oidc_issuer='https://other.example.test' WHERE id=$1`},
		{"client", `UPDATE organizations SET console_oidc_client_id='other' WHERE id=$1`},
		{"scheme", `UPDATE organizations SET console_oidc_subject_scheme='mesh' WHERE id=$1`},
		{"subject", `UPDATE users SET external_ref='other' WHERE org_id=$1`},
		{"removed", `UPDATE users SET status='removed',removed_at=now() WHERE org_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, p, _ := openSessionFixture(t, KindUser)
			ctx := context.Background()
			cfg := ConsoleOIDC{Issuer: "https://idp.example.test", ClientID: "console", SubjectScheme: SubjectSchemeOIDC, Enabled: true, TokenLogin: true}
			if err := r.SetConsoleOIDC(ctx, p.OrgID, cfg, "console-oidc"); err != nil {
				t.Fatal("configure")
			}
			const ref = "oidc:https://idp.example.test#user"
			if _, err := r.db.Exec(ctx, `UPDATE users SET external_ref=$2 WHERE id=$1`, p.ID, ref); err != nil {
				t.Fatal("bind")
			}
			h, _, err := r.OpenOIDCSession(ctx, p.OrgID, p.ID, cfg, ref)
			if err != nil {
				t.Fatal("positive control")
			}
			if _, err := r.db.Exec(ctx, tc.change, p.OrgID); err != nil {
				t.Fatal("change binding")
			}
			if _, err := r.LookupSession(ctx, h); !errors.Is(err, ErrNoSession) {
				t.Fatal("session survived changed binding")
			}
			if _, _, err := r.OpenOIDCSession(ctx, p.OrgID, p.ID, cfg, ref); !errors.Is(err, ErrNoSession) {
				t.Fatal("opened session from stale binding")
			}
		})
	}
}

func TestConsoleTokenLoginPolicy(t *testing.T) {
	r, token, p, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	if _, _, err := r.OpenConsoleTokenSession(ctx, token); err != nil {
		t.Fatal("default token login refused")
	}
	cfg := ConsoleOIDC{Issuer: "https://idp.example.test", ClientID: "console", SubjectScheme: SubjectSchemeOIDC, Enabled: true, TokenLogin: false}
	if err := r.SetConsoleOIDC(ctx, p.OrgID, cfg, "console-oidc"); err != nil {
		t.Fatal("configure")
	}
	if _, _, err := r.OpenConsoleTokenSession(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("token form bypassed host policy")
	}
	// Federation has its own verified entry point and still uses OpenSession.
	if _, _, err := r.OpenSession(ctx, token); err != nil {
		t.Fatal("federation session refused by token-form policy")
	}
}
