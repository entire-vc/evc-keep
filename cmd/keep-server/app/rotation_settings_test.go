package app

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/config"
)

func lookupOf(set map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := set[k]; return v, ok }
}

// A build without the rotation plugin must stop on any of its settings, not
// hand a secret meant for Mesh to the generator.
func TestCheckRotatorSettings_CoreRefusesAnyOfThree(t *testing.T) {
	const canary = "/canary-value-must-not-be-printed"
	for _, name := range rotatorSettings {
		err := checkRotatorSettings(Options{}, lookupOf(map[string]string{name: canary}))
		if err == nil {
			t.Fatalf("%s alone must refuse the start", name)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("%s: the value leaked into the error", name)
		}
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: the error must name the variable", name)
		}
	}
	full := map[string]string{}
	for _, name := range rotatorSettings {
		full[name] = canary
	}
	if checkRotatorSettings(Options{}, lookupOf(full)) == nil {
		t.Fatal("the full set must refuse the start")
	}
	// An empty value is still a configuration asked for.
	if checkRotatorSettings(Options{}, lookupOf(map[string]string{rotatorSettings[0]: ""})) == nil {
		t.Fatal("an empty value must refuse the start")
	}
}

func TestCheckRotatorSettings_NoneOrPluginBuildPasses(t *testing.T) {
	if err := checkRotatorSettings(Options{}, lookupOf(nil)); err != nil {
		t.Fatalf("no settings: %v", err)
	}
	full := map[string]string{}
	for _, name := range rotatorSettings {
		full[name] = "x"
	}
	plugin := Options{Rotators: func(RotatorTokenSource, *slog.Logger) (RotatorSource, error) { return nil, nil }}
	if err := checkRotatorSettings(plugin, lookupOf(full)); err != nil {
		t.Fatalf("a build with the plugin must pass: %v", err)
	}
}

// The check runs in the real start path before the database is touched: with
// an unreachable database the refusal still names the setting.
func TestRunServe_RefusesRotateSettingsBeforeDatabase(t *testing.T) {
	t.Setenv("KEEP_DATABASE_URL", "postgres://127.0.0.1:1/keep?sslmode=disable&connect_timeout=1")
	t.Setenv("KEEP_DEV_EPHEMERAL_TLS", "1")
	t.Setenv("KEEP_MESH_ROTATE_URL", "https://mesh.example.test")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	code := runServe(context.Background(), slog.New(slog.DiscardHandler), Options{})
	os.Stderr = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	// The captured text is not printed on failure: without the check the start
	// reaches the database and its error is not this test's evidence.
	if code != 1 || !strings.Contains(string(out), "KEEP_MESH_ROTATE_URL") {
		t.Fatalf("exit %d, no refusal naming the setting (%d bytes of output)", code, len(out))
	}
	if strings.Contains(string(out), "mesh.example.test") {
		t.Fatal("the value leaked into the message")
	}
}

// In the rotators' sealed mode the sealed service token may go only to the
// origin of KEEP_MESH_SELF_ROTATE_URL, with self-rotation on or seal-only;
// the token-file mode is untouched. Errors name variables, never values.
func TestCheckRotatorOrigin_SealedModeIsBoundToTheSelfRotateOrigin(t *testing.T) {
	plugin := Options{Rotators: func(RotatorTokenSource, *slog.Logger) (RotatorSource, error) { return nil, nil }}
	const mesh = "https://mesh.origin-a.test"
	sealed := func(rotateURL string) map[string]string {
		return map[string]string{"KEEP_MESH_ROTATE_URL": rotateURL, "KEEP_MESH_ROTATE_BINDINGS": "/etc/keep/bindings.json"}
	}
	refused := map[string]struct {
		self string
		env  map[string]string
	}{
		"other host":                  {mesh, sealed("https://mesh.origin-b.test")},
		"other port":                  {mesh, sealed("https://mesh.origin-a.test:8443")},
		"other scheme":                {mesh, sealed("http://mesh.origin-a.test")},
		"no self-rotate URL":          {"", sealed(mesh)},
		"empty token file is no file": {"", map[string]string{"KEEP_MESH_ROTATE_URL": mesh, "KEEP_MESH_ROTATE_BINDINGS": "/b", "KEEP_MESH_ROTATE_TOKEN_FILE": ""}},
		"rotate URL is not a URL":     {mesh, sealed("mesh.origin-a.test")},
		// Fold alike, dial apart: IDNA maps these to different hosts.
		"final sigma":         {"https://βόλος.origin-a.test", sealed("https://βόλοσ.origin-a.test")},
		"sharp s":             {"https://straße.origin-a.test", sealed("https://straẞe.origin-a.test")},
		"same non-ASCII host": {"https://straße.origin-a.test", sealed("https://straße.origin-a.test")},
		// One side non-ASCII is enough to refuse, either side.
		"non-ASCII rotate URL": {"https://keep.origin-a.test", sealed("https://\u212Aeep.origin-a.test")},
		"non-ASCII self URL":   {"https://\u212Aeep.origin-a.test", sealed("https://keep.origin-a.test")},
		"IPv6 zone":            {"https://[fe80::1%25eth0]", sealed("https://[fe80::1%25ETH0]")},
		// Same URL Host, no host name: sameOrigin passes it, the host check
		// refuses, and the path marks a value that must not reach the error.
		"empty hosts": {"https://:443", sealed("https://:443/origin-a")},
	}
	for name, c := range refused {
		err := checkRotatorOrigin(plugin, c.self, lookupOf(c.env))
		if err == nil {
			t.Fatalf("%s: the sealed token must not go to another origin", name)
		}
		for _, v := range []string{"origin-a", "origin-b", "/etc/keep"} {
			if strings.Contains(err.Error(), v) {
				t.Fatalf("%s: a value leaked into the error", name)
			}
		}
		if !strings.Contains(err.Error(), "KEEP_MESH_SELF_ROTATE_URL") || !strings.Contains(err.Error(), "KEEP_MESH_ROTATE_URL") {
			t.Fatalf("%s: the error must name both variables", name)
		}
	}
	passed := map[string]struct {
		self string
		env  map[string]string
		opts Options
	}{
		"same origin":                {mesh, sealed(mesh + "/api"), plugin},
		"same origin, case and path": {"HTTPS://Mesh.Origin-A.test/x", sealed(mesh), plugin},
		"token file, other origin":   {"", map[string]string{"KEEP_MESH_ROTATE_URL": "https://mesh.origin-b.test", "KEEP_MESH_ROTATE_BINDINGS": "/b", "KEEP_MESH_ROTATE_TOKEN_FILE": "/t"}, plugin},
		"no rotation":                {mesh, nil, plugin},
		"URL without bindings":       {"", map[string]string{"KEEP_MESH_ROTATE_URL": "https://mesh.origin-b.test"}, plugin},
		"no plugin":                  {"", sealed("https://mesh.origin-b.test"), Options{}},
	}
	for name, c := range passed {
		if err := checkRotatorOrigin(c.opts, c.self, lookupOf(c.env)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The origin check runs in the real start path before the plugin and the
// database: seal-only with a rotate URL of another origin refuses the start.
func TestRunServe_RefusesSealedRotatorsToAnotherOrigin(t *testing.T) {
	t.Setenv("KEEP_DATABASE_URL", "postgres://127.0.0.1:1/keep?sslmode=disable&connect_timeout=1")
	t.Setenv("KEEP_DEV_EPHEMERAL_TLS", "1")
	t.Setenv("KEEP_MESH_EXTENSION", "1")
	t.Setenv("KEEP_MESH_SVC_BOOTSTRAP_FILE", "/nonexistent/keep-bootstrap")
	t.Setenv("KEEP_MESH_SELF_ROTATE_ORG_ID", "5d1c0f43-4e0b-4f43-8a2b-2f4d9a0f77c2")
	t.Setenv("KEEP_MESH_SELF_ROTATE_URL", "https://mesh.origin-a.test")
	t.Setenv("KEEP_MESH_ROTATE_URL", "https://mesh.origin-b.test")
	t.Setenv("KEEP_MESH_ROTATE_BINDINGS", "/nonexistent/bindings.json")
	t.Setenv("KEEP_MESH_ROTATE_TOKEN_FILE", "")
	reached := false
	opts := Options{
		Rotators: func(RotatorTokenSource, *slog.Logger) (RotatorSource, error) { reached = true; return nil, nil },
		SelfRotate: func(config.MeshSelfRotate, SelfRotateStore, SelfRotateRestarts, *slog.Logger) (func(context.Context) error, error) {
			return nil, nil
		},
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	code := runServe(context.Background(), slog.New(slog.DiscardHandler), opts)
	os.Stderr = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if code != 1 || !strings.Contains(string(out), "KEEP_MESH_SELF_ROTATE_URL") || reached {
		t.Fatalf("exit %d, plugin reached %v, no refusal naming the origin (%d bytes of output)", code, reached, len(out))
	}
	if strings.Contains(string(out), "origin-b") || strings.Contains(string(out), "origin-a") {
		t.Fatal("a value leaked into the message")
	}
}
