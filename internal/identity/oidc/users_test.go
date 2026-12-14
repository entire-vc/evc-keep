package oidc

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testDB opens the migrated test database (CI: `keep-server migrate up`
// runs before go test). The subject lookup is never mocked.
func testDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("KEEP_DATABASE_URL")
	if dsn == "" {
		t.Skip("KEEP_DATABASE_URL not set — see CONTRIBUTING.md")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func seedOrg(t *testing.T, db *pgxpool.Pool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := db.Exec(context.Background(), `INSERT INTO organizations (id, name) VALUES ($1, $2)`, id, "org-"+id.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	return id
}

func seedUser(t *testing.T, db *pgxpool.Pool, org uuid.UUID, ref string, removed bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	q := `INSERT INTO users (id, org_id, email, external_ref) VALUES ($1, $2, $3, $4)`
	if removed {
		q = `INSERT INTO users (id, org_id, email, external_ref, status, removed_at) VALUES ($1, $2, $3, $4, 'removed', now())`
	}
	if _, err := db.Exec(context.Background(), q, id, org, id.String()+"@example.test", ref); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

// loginAs runs a whole login into org whose id_token carries sub and an
// e-mail claim.
func loginAs(t *testing.T, users *Users, org uuid.UUID, sub string, idp *testIdP, scheme string) (Login, error) {
	t.Helper()
	p := idp.provider()
	p.SubjectScheme = scheme
	ps := &providers{m: map[uuid.UUID]Provider{org: p}}
	rp := New(Options{Providers: ps, CallbackURL: testCallback, HTTPClient: idp.srv.Client()})
	idp.set(func(p *testIdP) {
		p.mint = withClaims(idp, func(c map[string]any) { c["sub"] = sub; c["email"] = "someone@example.test" })
	})
	start, err := rp.Begin(context.Background(), org)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	return rp.Login(context.Background(), users, start.Binding, idp.Authorize(start.AuthURL, ""))
}

// TestLoginMapsSubject: sub is matched to users.external_ref inside the
// organization the login was started for; an unknown subject is refused and
// nobody is created.
func TestLoginMapsSubject(t *testing.T) {
	db := testDB(t)
	users := NewUsers(db)
	idp := newTestIdP(t)
	org := seedOrg(t, db)
	sub := "sub-" + uuid.NewString()
	want := seedUser(t, db, org, "oidc:"+idp.issuer()+"#"+sub, false)
	login := func(t *testing.T, org uuid.UUID, sub string) (Login, error) {
		return loginAs(t, users, org, sub, idp, identity.SubjectSchemeOIDC)
	}

	t.Run("known_subject", func(t *testing.T) {
		got, err := login(t, org, sub)
		if err != nil {
			t.Fatalf("login refused: %v", err)
		}
		if got.UserID != want || got.OrgID != org || got.Method != MethodOIDC {
			t.Fatalf("login = %+v, want user %s in org %s by oidc", got, want, org)
		}
	})
	t.Run("unknown_subject", func(t *testing.T) {
		var before int
		if err := db.QueryRow(context.Background(), `SELECT count(*) FROM users WHERE org_id = $1`, org).Scan(&before); err != nil {
			t.Fatal(err)
		}
		unknown := "sub-" + uuid.NewString()
		if _, err := login(t, org, unknown); !errors.Is(err, ErrUnknownSubject) {
			t.Fatalf("err = %v, want ErrUnknownSubject", err)
		}
		var after int
		if err := db.QueryRow(context.Background(), `SELECT count(*) FROM users WHERE org_id = $1`, org).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != before {
			t.Fatalf("users in org went from %d to %d: an unknown subject created a user", before, after)
		}
	})
	t.Run("subject_of_another_org", func(t *testing.T) {
		other := seedOrg(t, db)
		if _, err := login(t, other, sub); !errors.Is(err, ErrUnknownSubject) {
			t.Fatalf("err = %v, want ErrUnknownSubject", err)
		}
	})
	t.Run("removed_user", func(t *testing.T) {
		gone := "sub-" + uuid.NewString()
		seedUser(t, db, org, "oidc:"+idp.issuer()+"#"+gone, true)
		if _, err := login(t, org, gone); !errors.Is(err, ErrUnknownSubject) {
			t.Fatalf("err = %v, want ErrUnknownSubject", err)
		}
	})
	t.Run("email_not_used", func(t *testing.T) {
		// The user's e-mail as the subject matches nobody: only external_ref counts.
		if _, err := login(t, org, want.String()+"@example.test"); !errors.Is(err, ErrUnknownSubject) {
			t.Fatalf("err = %v, want ErrUnknownSubject", err)
		}
	})
}

func TestLoginBindsIssuerAndScheme(t *testing.T) {
	db := testDB(t)
	users := NewUsers(db)
	idp := newTestIdP(t)
	other := newTestIdP(t)
	const sub = "aabbccdd-1234-4567-89ab-123456789abc"
	issuer := idp.issuer()
	for _, tc := range []struct {
		name, scheme, subject, stored string
		accept                        bool
	}{
		{"oidc", "oidc", sub, "oidc:" + issuer + "#" + sub, true},
		{"mesh", "mesh", sub, "mesh:" + issuer + ":" + sub, true},
		{"bare_sub", "oidc", sub, sub, false},
		{"other_issuer", "oidc", sub, "oidc:" + other.issuer() + "#" + sub, false},
		{"mesh_ref_under_oidc", "oidc", sub, "mesh:" + issuer + ":" + sub, false},
		{"oidc_ref_under_mesh", "mesh", sub, "oidc:" + issuer + "#" + sub, false},
		{"mesh_uppercase", "mesh", strings.ToUpper(sub), "mesh:" + issuer + ":" + strings.ToUpper(sub), false},
		{"mesh_urn", "mesh", "urn:uuid:" + sub, "mesh:" + issuer + ":urn:uuid:" + sub, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := seedOrg(t, db)
			want := seedUser(t, db, org, tc.stored, false)
			got, err := loginAs(t, users, org, tc.subject, idp, tc.scheme)
			if tc.accept {
				if err != nil || got.UserID != want || got.OrgID != org || got.Method != MethodOIDC {
					t.Fatal("known issuer-bound identity refused")
				}
			} else if !errors.Is(err, ErrUnknownSubject) {
				t.Fatal("accepted identity without its issuer-bound reference")
			}
		})
	}
}
