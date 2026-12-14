package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestConsoleOIDCConfiguration(t *testing.T) {
	db := testDB(t)
	r := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	const issuer = "https://idp.example.test"
	cfg := ConsoleOIDC{Issuer: issuer, ClientID: "console", SubjectScheme: SubjectSchemeOIDC, Enabled: true, TokenLogin: false}
	got, err := r.ConsoleOIDC(ctx, org)
	if err != nil || got.Enabled || !got.TokenLogin || got.SubjectScheme != SubjectSchemeOIDC {
		t.Fatal("unsafe default console setting")
	}
	if err := r.SetConsoleOIDC(ctx, org, cfg, "console-oidc"); err != nil {
		t.Fatal("configure OIDC")
	}
	if got, err := r.ConsoleOIDC(ctx, org); err != nil || got != cfg {
		t.Fatal("setting not persisted")
	}
	var reason string
	if err := db.QueryRow(ctx, `SELECT intent_reason FROM audit_records WHERE org_id=$1 AND action='org.console_oidc.changed'`, org.String()).Scan(&reason); err != nil {
		t.Fatal("setting not journaled")
	}
	if reason != "enabled=on token_login=off subject_scheme=oidc previous_subject_scheme=oidc issuer_changed=true client_id_changed=true" {
		t.Fatal("journal missing setting changes")
	}
	for _, scheme := range []string{"mesh", "unknown"} {
		bad := cfg
		bad.SubjectScheme = scheme
		if err := r.SetConsoleOIDC(ctx, org, bad, "console-oidc"); !errors.Is(err, ErrInvalidConsoleOIDC) {
			t.Fatal("accepted unknown scheme or Mesh without matching installation")
		}
		if got, _ := r.ConsoleOIDC(ctx, org); got != cfg {
			t.Fatal("refused setting changed configuration")
		}
	}
	t.Run("mesh_requires_matching_installation", func(t *testing.T) {
		if _, err := db.Exec(ctx, `INSERT INTO mesh_installations(workspace_id,org_id,mesh_url,installed_by) VALUES($1,$2,$3,$4)`, uuid.New(), org, "https://other.example.test", uuid.New()); err != nil {
			t.Fatal("seed installation")
		}
		mesh := cfg
		mesh.SubjectScheme = SubjectSchemeMesh
		if err := r.SetConsoleOIDC(ctx, org, mesh, "console-oidc"); !errors.Is(err, ErrInvalidConsoleOIDC) {
			t.Fatal("accepted another installation's issuer")
		}
		if _, err := db.Exec(ctx, `UPDATE mesh_installations SET mesh_url=$2 WHERE org_id=$1`, org, issuer+"/"); err != nil {
			t.Fatal("match installation")
		}
		if err := r.SetConsoleOIDC(ctx, org, mesh, "console-oidc"); err != nil {
			t.Fatal("matching Mesh installation refused")
		}
	})
	t.Run("database_scheme_check", func(t *testing.T) {
		if _, err := db.Exec(ctx, `UPDATE organizations SET console_oidc_subject_scheme='unknown' WHERE id=$1`, org); err == nil {
			t.Fatal("database accepts unknown subject scheme")
		}
	})
}

func TestConsoleOIDCRefusesInvalidConfiguration(t *testing.T) {
	for _, edit := range []func(*ConsoleOIDC){
		func(c *ConsoleOIDC) { c.Issuer += "?" },
		func(c *ConsoleOIDC) { c.Issuer += "#" },
		func(c *ConsoleOIDC) { c.Issuer = "http://idp.example.test" },
		func(c *ConsoleOIDC) { c.ClientID = "" },
		func(c *ConsoleOIDC) { c.ClientID = "a\nb" },
		func(c *ConsoleOIDC) { c.SubjectScheme = "unknown" },
		func(c *ConsoleOIDC) { c.Enabled = false },
	} {
		cfg := ConsoleOIDC{Issuer: "https://idp.example.test", ClientID: "console", SubjectScheme: SubjectSchemeOIDC, Enabled: true, TokenLogin: false}
		edit(&cfg)
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConsoleOIDC) {
			t.Fatal("unsafe console configuration accepted")
		}
	}
}
