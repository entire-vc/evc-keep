package identity

import (
	"strings"
	"testing"
)

func TestSubjectRefBindsIssuerAndScheme(t *testing.T) {
	const user = "aabbccdd-1234-4567-89ab-123456789abc"
	for _, tc := range []struct{ scheme, issuer, sub, want string }{
		{"oidc", "https://idp.example.test:8443", "x", "oidc:https://idp.example.test:8443#x"},
		{"oidc", "https://idp.example.test", "8443:x", "oidc:https://idp.example.test#8443:x"},
		{"oidc", "https://idp.example.test/", "x#y", "oidc:https://idp.example.test/#x#y"},
		{"mesh", "https://mesh.example.test/", user, "mesh:https://mesh.example.test:" + user},
	} {
		got, err := SubjectRef(tc.scheme, tc.issuer, tc.sub)
		if err != nil || got != tc.want {
			t.Errorf("ref mismatch for scheme %s: %v", tc.scheme, err)
		}
	}
	for _, tc := range []struct{ name, scheme, issuer, sub string }{
		{"unknown_scheme", "other", "https://idp.example.test", "x"},
		{"empty_subject", "oidc", "https://idp.example.test", ""},
		{"newline_subject", "oidc", "https://idp.example.test", "x\ny"},
		{"long_subject", "oidc", "https://idp.example.test", strings.Repeat("x", 256)},
		{"issuer_query", "oidc", "https://idp.example.test?x=y", "x"},
		{"issuer_empty_query", "oidc", "https://idp.example.test?", "x"},
		{"issuer_fragment", "oidc", "https://idp.example.test#x", "x"},
		{"issuer_empty_fragment", "oidc", "https://idp.example.test#", "x"},
		{"issuer_http", "oidc", "http://idp.example.test", "x"},
		{"issuer_userinfo", "oidc", "https://user@idp.example.test", "x"},
		{"mesh_uppercase", "mesh", "https://mesh.example.test", strings.ToUpper(user)},
		{"mesh_urn", "mesh", "https://mesh.example.test", "urn:uuid:" + user},
		{"mesh_not_uuid", "mesh", "https://mesh.example.test", "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ref, err := SubjectRef(tc.scheme, tc.issuer, tc.sub); err != ErrInvalidSubjectRef || ref != "" {
				t.Fatal("invalid identity produced a reference")
			}
		})
	}
}
