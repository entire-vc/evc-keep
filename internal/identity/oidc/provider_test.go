package oidc

import "testing"

func TestProviderIssuerHasNoQueryOrFragment(t *testing.T) {
	for _, issuer := range []string{
		"https://idp.example.test?tenant=other",
		"https://idp.example.test?",
		"https://idp.example.test#fragment",
		"https://idp.example.test#",
	} {
		t.Run(issuer, func(t *testing.T) {
			if err := (Provider{Issuer: issuer, ClientID: "console"}).valid(); err == nil {
				t.Fatal("accepted issuer with a query or fragment delimiter")
			}
		})
	}
	if err := (Provider{Issuer: "https://idp.example.test:8443/path/", ClientID: "console"}).valid(); err != nil {
		t.Fatal("refused valid issuer")
	}
}
