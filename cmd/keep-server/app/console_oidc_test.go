package app

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

func TestConsoleOIDCCommand(t *testing.T) {
	pool := testPool(t)
	org, _ := bootstrapAcme(t, pool)
	ir := identity.NewRepo(pool)
	args := []string{"--org", org.String(), "--issuer", "https://idp.example.test", "--client-id", "console", "--token-login", "off"}
	var out, errb bytes.Buffer
	if code := consoleOIDC(context.Background(), ir, args, &out, &errb); code != 0 {
		t.Fatal("configuration command failed")
	}
	cfg, err := ir.ConsoleOIDC(context.Background(), org)
	if err != nil || !cfg.Enabled || cfg.TokenLogin || cfg.SubjectScheme != identity.SubjectSchemeOIDC {
		t.Fatal("command did not configure the requested login policy")
	}
	if !strings.Contains(out.String(), "subject_scheme=oidc") || errb.Len() != 0 {
		t.Fatal("command did not report policy identifiers")
	}
}

func TestConsoleOIDCArgumentRefusalsDoNotEchoInput(t *testing.T) {
	const marker = "private-input-probe"
	base := []string{"--org", uuid.NewString(), "--issuer", "https://idp.example.test", "--client-id", "console"}
	for _, extra := range [][]string{
		{"--issuer", "https://" + marker + "@idp.example.test"},
		{"--issuer", "https://idp.example.test?" + marker},
		{"--issuer", "https://idp.example.test#" + marker},
		{"--client-id", marker + "\n"},
		{"--subject-scheme", marker},
		{"--token-login", marker},
		{"--enabled", "off", "--token-login", "off"},
		{"--" + marker},
		{marker},
	} {
		args := append(append([]string{}, base...), extra...)
		var errb bytes.Buffer
		if _, _, code := consoleOIDCArgs(args, &errb); code == 0 || strings.Contains(errb.String(), marker) {
			t.Fatal("invalid argument accepted or echoed")
		}
	}
}
