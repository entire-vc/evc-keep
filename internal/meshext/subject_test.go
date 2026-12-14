package meshext

import (
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
)

func TestExternalRefMatchesSubjectRef(t *testing.T) {
	const user = "aabbccdd-1234-4567-89ab-123456789abc"
	const want = "mesh:https://mesh.example.test:" + user
	ref, err := identity.SubjectRef(identity.SubjectSchemeMesh, "https://mesh.example.test/", user)
	got, gotErr := ExternalRef("https://mesh.example.test", user)
	if err != nil || ref != want || gotErr != nil || got != want {
		t.Fatal("federation and OIDC subject references differ")
	}
	if got, err := ExternalRef("http://127.0.0.1:12345/", user); err != nil || got != "mesh:http://127.0.0.1:12345:"+user {
		t.Fatal("local federation reference changed")
	}
}

// A Mesh address that SubjectRef refuses must refuse the sign-in, never map
// every person of that installation onto one empty reference.
func TestExternalRefRefusesInsteadOfCollapsing(t *testing.T) {
	const user = "aabbccdd-1234-4567-89ab-123456789abc"
	for _, bad := range []struct{ url, sub string }{
		{"https://mesh.example.test?", user},
		{"https://mesh.example.test#", user},
		{"https://mesh.example.test", "not-a-uuid"},
		{"", user},
	} {
		if ref, err := ExternalRef(bad.url, bad.sub); err == nil || ref != "" {
			t.Fatalf("ExternalRef(%q, %q) = %q, want a refusal", bad.url, bad.sub, ref)
		}
	}
}

// url.Parse leaves RawQuery and Fragment empty for a bare trailing '?' or '#';
// the address must still be refused so it can never reach SubjectRef.
func TestValidMeshURLRefusesEmptyQueryAndFragment(t *testing.T) {
	if !ValidMeshURL("https://mesh.example.test") {
		t.Fatal("positive control: a plain https address must be valid")
	}
	for _, bad := range []string{"https://mesh.example.test?", "https://mesh.example.test#", "https://mesh.example.test/?#", "http://127.0.0.1:8080?"} {
		if ValidMeshURL(bad) {
			t.Fatalf("ValidMeshURL(%q) accepted an empty query or fragment", bad)
		}
	}
}
