package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// login runs Begin, the IdP's authorize step and Complete with the token
// mint returns (nil: the default valid RS256 token).
func login(t *testing.T, idp *testIdP, rp *RP, org uuid.UUID, mint func(g grant) string) (Identity, error) {
	t.Helper()
	idp.set(func(p *testIdP) { p.mint = mint })
	start, err := rp.Begin(context.Background(), org)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	return rp.Complete(context.Background(), start.Binding, idp.Authorize(start.AuthURL, ""))
}

// withClaims mints an RS256 token from the valid claims changed by edit.
func withClaims(idp *testIdP, edit func(c map[string]any)) func(g grant) string {
	return func(g grant) string {
		c := idp.claims(g.nonce)
		edit(c)
		return idp.signRS256(map[string]any{"alg": "RS256", "kid": "rsa1", "typ": "JWT"}, c, keyRSA)
	}
}

type mintCase struct {
	name string
	mint func(idp *testIdP) func(g grant) string
	want error
}

// signedWith mints the valid claims under header, signed with the named key.
func signedWith(header map[string]any, key string) func(idp *testIdP) func(g grant) string {
	return func(idp *testIdP) func(g grant) string {
		return func(g grant) string { return idp.sign(header, idp.claims(g.nonce), key) }
	}
}

func claimsEdit(edit func(c map[string]any)) func(idp *testIdP) func(g grant) string {
	return func(idp *testIdP) func(g grant) string { return withClaims(idp, edit) }
}

// refusalCases is every id_token the relying party must refuse, with the
// refusal it must give. The leak test runs the same table.
func refusalCases() []mintCase {
	return []mintCase{
		{"foreign_issuer", claimsEdit(func(c map[string]any) { c["iss"] = "https://evil.example.test" }), ErrIssuer},
		{"foreign_audience", claimsEdit(func(c map[string]any) { c["aud"] = "another-client" }), ErrAudience},
		{"audience_list_without_azp", claimsEdit(func(c map[string]any) { c["aud"] = []string{testClientID, "another-client"} }), ErrAudience},
		{"foreign_azp", claimsEdit(func(c map[string]any) { c["azp"] = "another-client" }), ErrAudience},
		{"expired", claimsEdit(func(c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }), ErrExpired},
		{"no_exp", claimsEdit(func(c map[string]any) { delete(c, "exp") }), ErrExpired},
		{"issued_in_future", claimsEdit(func(c map[string]any) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() }), ErrIssuedAt},
		{"issued_long_ago", claimsEdit(func(c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }), ErrIssuedAt},
		{"not_yet_valid", claimsEdit(func(c map[string]any) { c["nbf"] = time.Now().Add(5 * time.Minute).Unix() }), ErrIssuedAt},
		{"wrong_nonce", claimsEdit(func(c map[string]any) { c["nonce"] = "another-login" }), ErrNonce},
		{"no_nonce", claimsEdit(func(c map[string]any) { delete(c, "nonce") }), ErrNonce},
		{"empty_sub", claimsEdit(func(c map[string]any) { c["sub"] = "" }), ErrSubject},
		{"control_char_sub", claimsEdit(func(c map[string]any) { c["sub"] = "user\n42" }), ErrSubject},
		{"long_sub", claimsEdit(func(c map[string]any) { c["sub"] = strings.Repeat("s", maxSubject+1) }), ErrSubject},
		{"oversize_token", claimsEdit(func(c map[string]any) { c["pad"] = strings.Repeat("p", maxTokenBytes) }), ErrMalformed},
		{"alg_none", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				return encodeParts(idp.t, map[string]any{"alg": "none", "typ": "JWT"}, idp.claims(g.nonce)) + "."
			}
		}, ErrAlgorithm},
		{"alg_none_with_valid_signature", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.validToken(g.nonce), ".")
				return b64([]byte(`{"alg":"none","kid":"rsa1"}`)) + "." + parts[1] + "." + parts[2]
			}
		}, ErrAlgorithm},
		{"hs256_with_public_key", func(idp *testIdP) func(g grant) string {
			return func(g grant) string { return idp.signHS256WithPublicKey(idp.claims(g.nonce)) }
		}, ErrAlgorithm},
		{"rs384", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.validToken(g.nonce), ".")
				return b64([]byte(`{"alg":"RS384","kid":"rsa1"}`)) + "." + parts[1] + "." + parts[2]
			}
		}, ErrAlgorithm},
		// Key not in the JWKS: the published kid, signed by a key the IdP
		// never published.
		{"key_not_in_jwks", signedWith(map[string]any{"alg": "RS256", "kid": "rsa1"}, "alien"), ErrSignature},
		{"unknown_kid", signedWith(map[string]any{"alg": "RS256", "kid": "rotated-away"}, "alien"), ErrUnknownKey},
		{"es256_header_on_rsa_kid", signedWith(map[string]any{"alg": "ES256", "kid": "rsa1"}, "ec"), ErrUnknownKey},
		{"es256_key_not_in_jwks", signedWith(map[string]any{"alg": "ES256", "kid": "ec1"}, "ec2"), ErrSignature},
		{"es256_tampered_payload", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.signES256(map[string]any{"alg": "ES256", "kid": "ec1"}, idp.claims(g.nonce), keyEC), ".")
				c := idp.claims(g.nonce)
				c["sub"] = "admin"
				return parts[0] + "." + strings.Split(encodeParts(idp.t, map[string]any{}, c), ".")[1] + "." + parts[2]
			}
		}, ErrSignature},
		{"es256_signature_65_bytes", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.signES256(map[string]any{"alg": "ES256", "kid": "ec1"}, idp.claims(g.nonce), keyEC), ".")
				sig, _ := b64url.DecodeString(parts[2])
				return parts[0] + "." + parts[1] + "." + b64(append([]byte{0}, sig...))
			}
		}, ErrSignature},
		{"es256_signature_short", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.signES256(map[string]any{"alg": "ES256", "kid": "ec1"}, idp.claims(g.nonce), keyEC), ".")
				sig, _ := b64url.DecodeString(parts[2])
				return parts[0] + "." + parts[1] + "." + b64(sig[:20])
			}
		}, ErrSignature},
		// Keys the JWKS publishes but that must never verify: too short,
		// for encryption, for another algorithm, a kid published twice.
		{"jwks_weak_rsa_key", signedWith(map[string]any{"alg": "RS256", "kid": "weak"}, "weak"), ErrUnknownKey},
		{"jwks_encryption_key", signedWith(map[string]any{"alg": "RS256", "kid": "enc"}, "alien"), ErrUnknownKey},
		{"jwks_ps256_key", signedWith(map[string]any{"alg": "RS256", "kid": "ps256"}, "alien"), ErrUnknownKey},
		{"jwks_es384_key", signedWith(map[string]any{"alg": "ES256", "kid": "es384"}, "ec2"), ErrUnknownKey},
		{"jwks_duplicate_kid", signedWith(map[string]any{"alg": "RS256", "kid": "dup"}, "rsa"), ErrUnknownKey},
		{"kidless_with_many_keys", signedWith(map[string]any{"alg": "RS256"}, "rsa"), ErrUnknownKey},
		{"tampered_payload", func(idp *testIdP) func(g grant) string {
			return func(g grant) string {
				parts := strings.Split(idp.validToken(g.nonce), ".")
				c := idp.claims(g.nonce)
				c["sub"] = "admin"
				return parts[0] + "." + strings.Split(encodeParts(idp.t, map[string]any{}, c), ".")[1] + "." + parts[2]
			}
		}, ErrSignature},
		{"crit_header", signedWith(map[string]any{"alg": "RS256", "kid": "rsa1", "crit": []string{"x"}, "x": 1}, "rsa"), ErrMalformed},
		{"two_segments", func(idp *testIdP) func(g grant) string {
			return func(g grant) string { return strings.Join(strings.Split(idp.validToken(g.nonce), ".")[:2], ".") }
		}, ErrMalformed},
		{"no_id_token", func(idp *testIdP) func(g grant) string {
			return func(g grant) string { return "" }
		}, ErrExchange},
	}
}

// sign signs with one of the named test keys.
func (p *testIdP) sign(header, claims map[string]any, key string) string {
	switch key {
	case "rsa":
		return p.signRS256(header, claims, keyRSA)
	case "alien":
		return p.signRS256(header, claims, keyAlien)
	case "weak":
		return p.signRS256(header, claims, keyWeak)
	case "ec":
		return p.signES256(header, claims, keyEC)
	case "ec2":
		return p.signES256(header, claims, keyEC2)
	}
	p.t.Fatalf("unknown test key %v", key)
	return ""
}

// TestCompleteAccepts is the positive control of every refusal below: the
// same IdP, the same RP, a valid token, and the login succeeds.
func TestCompleteAccepts(t *testing.T) {
	cases := []struct {
		name     string
		onlyMain bool
		mint     func(idp *testIdP) func(g grant) string
	}{
		{"rs256", false, func(idp *testIdP) func(g grant) string { return nil }},
		{"es256", false, signedWith(map[string]any{"alg": "ES256", "kid": "ec1"}, "ec")},
		// The only ES256 key in the full set: es384 is filtered out.
		{"es256_kidless", false, signedWith(map[string]any{"alg": "ES256"}, "ec")},
		{"rs256_kidless_single_key", true, signedWith(map[string]any{"alg": "RS256"}, "rsa")},
		{"exp_within_skew", false, claimsEdit(func(c map[string]any) { c["exp"] = time.Now().Add(-30 * time.Second).Unix() })},
		{"aud_list_with_azp", false, claimsEdit(func(c map[string]any) { c["aud"] = []string{testClientID, "other"}; c["azp"] = testClientID })},
		{"sub_at_limit", false, claimsEdit(func(c map[string]any) { c["sub"] = strings.Repeat("s", maxSubject) })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idp := newTestIdP(t)
			idp.set(func(p *testIdP) { p.onlyMain = c.onlyMain })
			rp, org, _ := newTestRP(t, idp)
			id, err := login(t, idp, rp, org, c.mint(idp))
			if err != nil {
				t.Fatalf("valid login refused: %v", err)
			}
			if id.Subject == "" || id.Issuer != idp.issuer() || id.OrgID != org {
				t.Fatalf("identity = %+v", id)
			}
		})
	}
}

// TestCompleteRefusals: every check of the id_token refuses on its own,
// with its own error.
func TestCompleteRefusals(t *testing.T) {
	for _, c := range refusalCases() {
		t.Run(c.name, func(t *testing.T) {
			idp := newTestIdP(t)
			rp, org, _ := newTestRP(t, idp)
			_, err := login(t, idp, rp, org, c.mint(idp))
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// TestStateIsOneTime: state belongs to one browser binding, is accepted
// once, and dies after ten minutes.
func TestStateIsOneTime(t *testing.T) {
	begin := func(t *testing.T, idp *testIdP, rp *RP, org uuid.UUID) (Start, url.Values) {
		t.Helper()
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		return s, idp.Authorize(s.AuthURL, "")
	}
	with := func(q url.Values, k, v string) url.Values {
		c := url.Values{}
		for a, b := range q {
			c[a] = append([]string(nil), b...)
		}
		c.Set(k, v)
		return c
	}
	t.Run("replayed_state", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		s, cb := begin(t, idp, rp, org)
		if _, err := rp.Complete(context.Background(), s.Binding, cb); err != nil {
			t.Fatalf("first completion refused: %v", err)
		}
		cb2 := idp.Authorize(s.AuthURL, "")
		if _, err := rp.Complete(context.Background(), s.Binding, cb2); !errors.Is(err, ErrState) {
			t.Fatalf("replay err = %v, want ErrState", err)
		}
	})
	t.Run("state_burned_by_failure", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		s, cb := begin(t, idp, rp, org)
		if _, err := rp.Complete(context.Background(), s.Binding, with(cb, "state", cb.Get("state")+"x")); !errors.Is(err, ErrState) {
			t.Fatalf("wrong state err = %v", err)
		}
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrState) {
			t.Fatalf("retry after a wrong state err = %v, want ErrState", err)
		}
	})
	t.Run("empty_state", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		s, cb := begin(t, idp, rp, org)
		if _, err := rp.Complete(context.Background(), s.Binding, with(cb, "state", "")); !errors.Is(err, ErrState) {
			t.Fatalf("err = %v, want ErrState", err)
		}
	})
	for _, field := range []string{"org", "code", "state", "iss", "error"} {
		t.Run("duplicate_"+field, func(t *testing.T) {
			idp := newTestIdP(t)
			rp, org, _ := newTestRP(t, idp)
			s, cb := begin(t, idp, rp, org)
			bad := with(cb, field, cb.Get(field))
			bad.Add(field, "duplicate")
			want := ErrMalformed
			if field == "iss" {
				want = ErrMixUp
			}
			if _, err := rp.Complete(context.Background(), s.Binding, bad); !errors.Is(err, want) {
				t.Fatal("duplicate callback parameter was not refused")
			}
			if _, _, calls, _ := idp.seen(); calls != 0 {
				t.Fatal("ambiguous callback reached the token endpoint")
			}
			if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrState) {
				t.Fatal("ambiguous callback did not consume the login")
			}
		})
	}
	t.Run("unknown_binding_empty_state", func(t *testing.T) {
		// A binding that was never issued meets the zero login, whose state
		// is empty: an empty state must not match it.
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		_, cb := begin(t, idp, rp, org)
		q := with(cb, "state", "")
		q.Set("org", uuid.Nil.String())
		if _, err := rp.Complete(context.Background(), bindingPrefix+"never-issued", q); !errors.Is(err, ErrState) {
			t.Fatalf("err = %v, want ErrState", err)
		}
		if _, _, tokens, _ := idp.seen(); tokens != 0 {
			t.Fatalf("token endpoint called %d times", tokens)
		}
	})
	t.Run("other_browser_binding", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		_, cbA := begin(t, idp, rp, org)
		b, _ := begin(t, idp, rp, org)
		if _, err := rp.Complete(context.Background(), b.Binding, cbA); !errors.Is(err, ErrState) {
			t.Fatalf("state of login A with binding of B err = %v, want ErrState", err)
		}
	})
	t.Run("no_binding", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		_, cb := begin(t, idp, rp, org)
		if _, err := rp.Complete(context.Background(), "", cb); !errors.Is(err, ErrState) {
			t.Fatalf("err = %v, want ErrState", err)
		}
	})
	t.Run("expired_after_ttl", func(t *testing.T) {
		idp := newTestIdP(t)
		now := time.Now()
		rp, org := newRPAt(t, idp, &now)
		s, cb := begin(t, idp, rp, org)
		now = now.Add(pendingTTL + time.Second)
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrState) {
			t.Fatalf("err = %v, want ErrState", err)
		}
	})
}

// newRPAt is an RP for one organization whose clock is *now.
func newRPAt(t *testing.T, idp *testIdP, now *time.Time) (*RP, uuid.UUID) {
	t.Helper()
	org := uuid.New()
	ps := &providers{m: map[uuid.UUID]Provider{org: idp.provider()}}
	return New(Options{Providers: ps, CallbackURL: testCallback, HTTPClient: idp.srv.Client(), Now: func() time.Time { return *now }}), org
}

// TestMixUp: one relying party serves the IdPs of every organization. A
// callback is accepted only for the organization and the IdP its login was
// started with, and that is checked before the code goes anywhere.
func TestMixUp(t *testing.T) {
	t.Run("callback_of_another_org", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, ps := newTestRP(t, idp)
		other := uuid.New()
		ps.setOrg(other, idp.provider())
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatal(err)
		}
		cb := idp.Authorize(s.AuthURL, "")
		cb.Set("org", other.String())
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrMixUp) {
			t.Fatalf("err = %v, want ErrMixUp", err)
		}
		if _, _, tokens, _ := idp.seen(); tokens != 0 {
			t.Fatalf("token endpoint called %d times", tokens)
		}
	})
	t.Run("attacker_idp_relays_to_victim_idp", func(t *testing.T) {
		// The victim starts a login into org B, whose IdP the attacker runs.
		// The attacker sends the browser on to org A's honest IdP with org
		// A's client and redirect URI; the honest IdP returns its code to
		// org A's callback. The relying party must refuse before sending the
		// honest code to the attacker's token endpoint.
		idpA, idpB := newTestIdP(t), newTestIdP(t)
		ps := &providers{m: map[uuid.UUID]Provider{}}
		orgA, orgB := uuid.New(), uuid.New()
		ps.setOrg(orgA, idpA.provider())
		ps.setOrg(orgB, idpB.provider())
		// httptest TLS servers share one certificate: one client reaches both.
		rp := New(Options{Providers: ps, CallbackURL: testCallback, HTTPClient: idpA.srv.Client(), Now: time.Now})
		s, err := rp.Begin(context.Background(), orgB)
		if err != nil {
			t.Fatal(err)
		}
		qB, _ := url.Parse(s.AuthURL)
		relay := url.Values{}
		for k, v := range qB.Query() {
			relay[k] = v
		}
		redirectA, err := rp.s.redirectFor(orgA)
		if err != nil {
			t.Fatal(err)
		}
		relay.Set("redirect_uri", redirectA)
		cb := idpA.Authorize(idpA.issuer()+"/authorize?"+relay.Encode(), "")
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrMixUp) {
			t.Fatalf("err = %v, want ErrMixUp", err)
		}
		for name, idp := range map[string]*testIdP{"honest": idpA, "attacker": idpB} {
			if _, _, tokens, _ := idp.seen(); tokens != 0 {
				t.Fatalf("%s token endpoint called %d times", name, tokens)
			}
		}
	})
	issCase := func(t *testing.T, advertise bool, iss func(issuer string) []string) error {
		t.Helper()
		idp := newTestIdP(t)
		idp.set(func(p *testIdP) {
			if advertise {
				p.discovery["authorization_response_iss_parameter_supported"] = true
			}
		})
		rp, org, _ := newTestRP(t, idp)
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatal(err)
		}
		cb := idp.Authorize(s.AuthURL, "")
		cb.Del("iss")
		for _, v := range iss(idp.issuer()) {
			cb.Add("iss", v)
		}
		_, err = rp.Complete(context.Background(), s.Binding, cb)
		if errors.Is(err, ErrMixUp) {
			if _, _, tokens, _ := idp.seen(); tokens != 0 {
				t.Fatalf("token endpoint called %d times after a mix-up", tokens)
			}
		}
		return err
	}
	t.Run("iss_of_another_idp", func(t *testing.T) {
		if err := issCase(t, false, func(string) []string { return []string{"https://evil.example.test"} }); !errors.Is(err, ErrMixUp) {
			t.Fatalf("err = %v, want ErrMixUp", err)
		}
	})
	t.Run("iss_twice", func(t *testing.T) {
		if err := issCase(t, false, func(own string) []string { return []string{own, "https://evil.example.test"} }); !errors.Is(err, ErrMixUp) {
			t.Fatalf("err = %v, want ErrMixUp", err)
		}
	})
	t.Run("iss_missing_when_advertised", func(t *testing.T) {
		if err := issCase(t, true, func(string) []string { return nil }); !errors.Is(err, ErrMixUp) {
			t.Fatalf("err = %v, want ErrMixUp", err)
		}
	})
	t.Run("iss_correct_accepted", func(t *testing.T) {
		idp := newTestIdP(t)
		idp.set(func(p *testIdP) {
			p.sendIss = true
			p.discovery["authorization_response_iss_parameter_supported"] = true
		})
		rp, org, _ := newTestRP(t, idp)
		if _, err := login(t, idp, rp, org, nil); err != nil {
			t.Fatalf("login with the right iss refused: %v", err)
		}
	})
	t.Run("provider_changed_during_login", func(t *testing.T) {
		for name, change := range map[string]func(p Provider, other *testIdP) Provider{
			"issuer":         func(p Provider, other *testIdP) Provider { p.Issuer = other.issuer(); return p },
			"client_id":      func(p Provider, _ *testIdP) Provider { p.ClientID = "another-client"; return p },
			"subject_scheme": func(p Provider, _ *testIdP) Provider { p.SubjectScheme = "mesh"; return p },
		} {
			t.Run(name, func(t *testing.T) {
				idp, other := newTestIdP(t), newTestIdP(t)
				rp, org, ps := newTestRP(t, idp)
				s, err := rp.Begin(context.Background(), org)
				if err != nil {
					t.Fatal(err)
				}
				ps.setOrg(org, change(idp.provider(), other))
				if _, err := rp.Complete(context.Background(), s.Binding, idp.Authorize(s.AuthURL, "")); !errors.Is(err, ErrProviderChanged) {
					t.Fatalf("err = %v, want ErrProviderChanged", err)
				}
				if _, _, tokens, _ := idp.seen(); tokens != 0 {
					t.Fatalf("token endpoint called %d times", tokens)
				}
			})
		}
	})
	t.Run("oidc_switched_off_during_login", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, ps := newTestRP(t, idp)
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatal(err)
		}
		ps.mu.Lock()
		delete(ps.m, org)
		ps.mu.Unlock()
		if _, err := rp.Complete(context.Background(), s.Binding, idp.Authorize(s.AuthURL, "")); !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("err = %v, want ErrNotConfigured", err)
		}
	})
	t.Run("idp_refused", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatal(err)
		}
		cb := idp.Authorize(s.AuthURL, "")
		cb.Set("error", "access_denied")
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrDenied) {
			t.Fatalf("err = %v, want ErrDenied", err)
		}
		if _, _, tokens, _ := idp.seen(); tokens != 0 {
			t.Fatalf("token endpoint called %d times", tokens)
		}
	})
	t.Run("no_code", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		s, err := rp.Begin(context.Background(), org)
		if err != nil {
			t.Fatal(err)
		}
		cb := idp.Authorize(s.AuthURL, "")
		cb.Del("code")
		if _, err := rp.Complete(context.Background(), s.Binding, cb); !errors.Is(err, ErrExchange) {
			t.Fatalf("err = %v, want ErrExchange", err)
		}
	})
}

// TestPKCEAndPublicClient: the verifier the token endpoint receives is the
// RFC 7636 preimage of the challenge (the test IdP checks it), is not in the
// redirect, and no client secret is sent (the test IdP refuses one).
func TestPKCEAndPublicClient(t *testing.T) {
	idp := newTestIdP(t)
	rp, org, _ := newTestRP(t, idp)
	if _, err := login(t, idp, rp, org, nil); err != nil {
		t.Fatalf("login: %v", err)
	}
	_, _, _, verifiers := idp.seen()
	if len(verifiers) != 1 {
		t.Fatalf("token endpoint saw %d verifiers", len(verifiers))
	}
	v := verifiers[0]
	if len(v) < 43 || len(v) > 128 || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~") != "" {
		t.Fatalf("verifier is not RFC 7636: len %d", len(v))
	}
}

// TestDiscovery: https only, the document must name its own issuer and
// offer S256 and an accepted algorithm, and it is fetched once per provider
// while fresh.
func TestDiscovery(t *testing.T) {
	beginWith := func(t *testing.T, edit func(idp *testIdP) map[string]any) error {
		t.Helper()
		idp := newTestIdP(t)
		over := edit(idp)
		idp.set(func(p *testIdP) {
			for k, v := range over {
				p.discovery[k] = v
			}
		})
		rp, org, _ := newTestRP(t, idp)
		_, err := rp.Begin(context.Background(), org)
		return err
	}
	plain := func(idp *testIdP, path string) string {
		return strings.Replace(idp.issuer(), "https://", "http://", 1) + path
	}
	for _, c := range []struct {
		name string
		edit func(idp *testIdP) map[string]any
		want error
	}{
		{"http_authorization_endpoint", func(idp *testIdP) map[string]any {
			return map[string]any{"authorization_endpoint": plain(idp, "/authorize")}
		}, ErrInsecure},
		{"http_token_endpoint", func(idp *testIdP) map[string]any {
			return map[string]any{"token_endpoint": plain(idp, "/token")}
		}, ErrInsecure},
		{"http_jwks_uri", func(idp *testIdP) map[string]any {
			return map[string]any{"jwks_uri": plain(idp, "/jwks")}
		}, ErrInsecure},
		{"issuer_mismatch", func(idp *testIdP) map[string]any {
			return map[string]any{"issuer": "https://evil.example.test"}
		}, ErrDiscovery},
		{"no_s256", func(idp *testIdP) map[string]any {
			return map[string]any{"code_challenge_methods_supported": []string{"plain"}}
		}, ErrDiscovery},
		{"only_hs256", func(idp *testIdP) map[string]any {
			return map[string]any{"id_token_signing_alg_values_supported": []string{"HS256", "none"}}
		}, ErrDiscovery},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := beginWith(t, c.edit); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	t.Run("http_issuer", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, ps := newTestRP(t, idp)
		ps.setOrg(org, Provider{Issuer: "http://idp.example.test", ClientID: testClientID})
		if _, err := rp.Begin(context.Background(), org); !errors.Is(err, ErrInsecure) {
			t.Fatalf("err = %v, want ErrInsecure", err)
		}
	})
	t.Run("redirect_not_followed", func(t *testing.T) {
		// The hop answers discovery with a redirect to a plain-http server
		// that serves a document valid for the hop. Following it would start
		// a login on metadata fetched without TLS.
		var hopAddr atomic.Value
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hopURL, _ := hopAddr.Load().(string)
			writeJSON(w, map[string]any{"issuer": hopURL, "authorization_endpoint": hopURL + "/authorize",
				"token_endpoint": hopURL + "/token", "jwks_uri": hopURL + "/jwks"})
		}))
		defer plainSrv.Close()
		hop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainSrv.URL+"/.well-known/openid-configuration", http.StatusFound)
		}))
		defer hop.Close()
		hopAddr.Store(hop.URL)
		org := uuid.New()
		ps := &providers{m: map[uuid.UUID]Provider{org: {Issuer: hop.URL, ClientID: testClientID}}}
		rp := New(Options{Providers: ps, CallbackURL: testCallback, HTTPClient: hop.Client()})
		if _, err := rp.Begin(context.Background(), org); !errors.Is(err, ErrDiscovery) {
			t.Fatalf("err = %v, want ErrDiscovery", err)
		}
	})
	t.Run("cached", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		for i := 0; i < 3; i++ {
			if _, err := login(t, idp, rp, org, nil); err != nil {
				t.Fatalf("login %d: %v", i, err)
			}
		}
		if disc, jwks, _, _ := idp.seen(); disc != 1 || jwks != 1 {
			t.Fatalf("discovery fetched %d times, jwks %d times; want 1 and 1", disc, jwks)
		}
	})
	t.Run("unknown_kid_refetch_bounded", func(t *testing.T) {
		idp := newTestIdP(t)
		rp, org, _ := newTestRP(t, idp)
		bad := signedWith(map[string]any{"alg": "RS256", "kid": "rotated-away"}, "alien")(idp)
		for i := 0; i < 3; i++ {
			if _, err := login(t, idp, rp, org, bad); !errors.Is(err, ErrUnknownKey) {
				t.Fatalf("login %d err = %v", i, err)
			}
		}
		if _, jwks, _, _ := idp.seen(); jwks != 1 {
			t.Fatalf("jwks fetched %d times within a minute; want 1", jwks)
		}
	})
}

// TestConfigRefused: an unusable organization setting or callback URL
// refuses the login before anything is sent to the IdP.
func TestConfigRefused(t *testing.T) {
	idp := newTestIdP(t)
	for name, c := range map[string]struct {
		p    Provider
		want error
	}{
		"empty_client_id":   {Provider{Issuer: idp.issuer()}, ErrConfig},
		"newline_client_id": {Provider{Issuer: idp.issuer(), ClientID: "a\nb"}, ErrConfig},
		"long_client_id":    {Provider{Issuer: idp.issuer(), ClientID: strings.Repeat("c", 256)}, ErrConfig},
	} {
		t.Run(name, func(t *testing.T) {
			rp, org, ps := newTestRP(t, idp)
			ps.setOrg(org, c.p)
			if _, err := rp.Begin(context.Background(), org); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	t.Run("org_without_oidc", func(t *testing.T) {
		rp, _, _ := newTestRP(t, idp)
		if _, err := rp.Begin(context.Background(), uuid.New()); !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("err = %v, want ErrNotConfigured", err)
		}
	})
	t.Run("no_providers", func(t *testing.T) {
		rp := New(Options{CallbackURL: testCallback})
		if _, err := rp.Begin(context.Background(), uuid.New()); !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("err = %v, want ErrNotConfigured", err)
		}
	})
	t.Run("lookup_failed", func(t *testing.T) {
		rp := New(Options{Providers: failingProviders{}, CallbackURL: testCallback})
		if _, err := rp.Begin(context.Background(), uuid.New()); !errors.Is(err, ErrLookup) {
			t.Fatalf("err = %v, want ErrLookup", err)
		}
	})
	for name, c := range map[string]struct {
		callback string
		want     error
	}{
		"http_callback":           {"http://keep.example.test/console/login/oidc/callback", ErrConfig},
		"relative_callback":       {"/console/login/oidc/callback", ErrConfig},
		"callback_with_query":     {testCallback + "?next=x", ErrConfig},
		"callback_with_userinfo":  {"https://u@keep.example.test/console/login/oidc/callback", ErrConfig},
		"loopback_http_accepted":  {"http://127.0.0.1:8080/console/login/oidc/callback", nil},
		"localhost_http_accepted": {"http://localhost:8080/console/login/oidc/callback", nil},
	} {
		t.Run(name, func(t *testing.T) {
			org := uuid.New()
			ps := &providers{m: map[uuid.UUID]Provider{org: idp.provider()}}
			rp := New(Options{Providers: ps, CallbackURL: c.callback, HTTPClient: idp.srv.Client()})
			s, err := rp.Begin(context.Background(), org)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if c.want == nil && queryParam(t, queryParam(t, s.AuthURL, "redirect_uri"), "org") != org.String() {
				t.Fatalf("redirect_uri does not name the organization")
			}
		})
	}
}

type failingProviders struct{}

func (failingProviders) OrgProvider(context.Context, uuid.UUID) (Provider, error) {
	return Provider{}, errors.New("connection refused to db.internal:5432")
}

// TestPendingLimits: an organization's flood of unfinished logins stops at
// its own cap, leaves other organizations able to log in, and expired logins
// free their places.
func TestPendingLimits(t *testing.T) {
	idp := newTestIdP(t)
	now := time.Now()
	rp, org := newRPAt(t, idp, &now)
	other := uuid.New()
	rp.s.providers.(*providers).setOrg(other, idp.provider())
	for i := 0; i < maxPendingPerOrg; i++ {
		if _, err := rp.Begin(context.Background(), org); err != nil {
			t.Fatalf("begin %d: %v", i, err)
		}
	}
	if _, err := rp.Begin(context.Background(), org); !errors.Is(err, ErrBusy) {
		t.Fatalf("begin over the cap err = %v, want ErrBusy", err)
	}
	if _, err := rp.Begin(context.Background(), other); err != nil {
		t.Fatalf("another organization was locked out: %v", err)
	}
	now = now.Add(pendingTTL + sweepGap)
	if _, err := rp.Begin(context.Background(), org); err != nil {
		t.Fatalf("begin after the flood expired: %v", err)
	}
}
