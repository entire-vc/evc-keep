package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

// leakRun is one login taken down one path, with everything it produced
// that a caller may print and every piece of login material it carried.
type leakRun struct {
	probes  []canary.Canary
	out     []string
	err     error
	authURL string
}

// runForLeaks begins a login, has the IdP authorize it with a canary as the
// code, lets edit change the callback, completes it, replays it, and then
// collects the probes and every printed form of the results.
func runForLeaks(t *testing.T, idp *testIdP, mint func(g grant) string, edit func(q url.Values, code canary.Canary)) leakRun {
	t.Helper()
	rp, org, _ := newTestRP(t, idp)
	code := canary.New()
	var mu sync.Mutex
	var tokens []string
	idp.set(func(p *testIdP) {
		p.mint = func(g grant) string {
			tok := idp.validToken(g.nonce)
			if mint != nil {
				tok = mint(g)
			}
			// A refusal may return no id_token at all. There is then no
			// token material to probe; an empty probe matches every output.
			if tok != "" {
				mu.Lock()
				tokens = append(tokens, tok)
				mu.Unlock()
			}
			return tok
		}
	})
	start, err := rp.Begin(context.Background(), org)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	cb := idp.Authorize(start.AuthURL, code.Value(0))
	state := cb.Get("state")
	if edit != nil {
		edit(cb, code)
	}
	id, cerr := rp.Complete(context.Background(), start.Binding, cb)
	// The same callback again takes the replay path.
	_, rerr := rp.Complete(context.Background(), start.Binding, cb)
	if rerr == nil {
		t.Errorf("a replayed callback was accepted")
	}

	r := leakRun{err: cerr, authURL: start.AuthURL}
	r.probes = append(r.probes, code, canary.Of(state), canary.Of(queryParam(t, start.AuthURL, "nonce")),
		canary.Of(start.Binding), canary.Of(strings.TrimPrefix(start.Binding, bindingPrefix)))
	_, _, _, verifiers := idp.seen()
	for _, v := range verifiers {
		r.probes = append(r.probes, canary.Of(v))
	}
	mu.Lock()
	for _, tok := range tokens {
		r.probes = append(r.probes, canary.Of(tok))
		for _, part := range strings.Split(tok, ".") {
			if len(part) >= 16 {
				r.probes = append(r.probes, canary.Of(part))
			}
		}
	}
	mu.Unlock()

	var js, txt bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&js, nil), slog.NewTextHandler(&txt, nil)} {
		slog.New(h).Info("oidc", "start", start, "rp", rp, "identity", id, "complete_err", cerr, "replay_err", rerr)
	}
	marshalled, _ := json.Marshal(map[string]any{"start": start, "rp": rp, "identity": id})
	text, _ := start.MarshalText()
	r.out = append(r.out, js.String(), txt.String(), string(marshalled), string(text),
		start.String(), start.GoString(),
		fmt.Sprintf("%v %+v %#v %s %q", start, start, start, start, start),
		fmt.Sprintf("%v %+v %#v %v %+v %#v", rp, rp, rp, *rp, *rp, *rp),
		fmt.Sprintf("%v %+v %#v", id, id, id))
	for _, e := range []error{cerr, rerr} {
		if e != nil {
			r.out = append(r.out, e.Error(), fmt.Sprintf("%v %+v %#v", e, e, e))
		}
	}
	return r
}

// leaks lists what of the login material reached an output, and a verifier
// or token in the authorization URL (the place state, nonce and the
// challenge belong; the PKCE verifier never goes there).
func (r leakRun) leaks() []string {
	var found []string
	for _, s := range r.out {
		for i, p := range r.probes {
			if p.In(s) {
				found = append(found, fmt.Sprintf("probe %d leaked into output: %.200s", i, s))
			}
		}
	}
	for i, p := range r.probes {
		if i >= firstExchangeProbe && p.In(r.authURL) {
			found = append(found, fmt.Sprintf("probe %d is in the authorization URL", i))
		}
	}
	return found
}

// firstExchangeProbe: probes from here on (verifiers, tokens) never belong
// in the authorization URL.
const firstExchangeProbe = 5

func (r leakRun) check(t *testing.T) {
	t.Helper()
	for _, l := range r.leaks() {
		t.Error(l)
	}
}

// TestNoLoginMaterialLeaks runs the login down every path it can take, each
// refusal of the id_token included, and checks that the authorization code,
// the id_token, state, nonce, the PKCE verifier and the browser binding
// never reach what a caller may print: an error's text, a log record of the
// results (JSON and text), their fmt, JSON and text forms.
func TestNoLoginMaterialLeaks(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		r := runForLeaks(t, newTestIdP(t), nil, nil)
		if r.err != nil {
			t.Fatalf("login refused: %v", r.err)
		}
		r.check(t)
	})
	for _, c := range refusalCases() {
		t.Run(c.name, func(t *testing.T) {
			idp := newTestIdP(t)
			r := runForLeaks(t, idp, c.mint(idp), nil)
			if r.err == nil {
				t.Fatal("refusal case was accepted")
			}
			r.check(t)
		})
	}
	edits := map[string]func(q url.Values, code canary.Canary){
		"wrong_state":   func(q url.Values, _ canary.Canary) { q.Set("state", q.Get("state")+"x") },
		"empty_state":   func(q url.Values, _ canary.Canary) { q.Set("state", "") },
		"mixed_up_org":  func(q url.Values, _ canary.Canary) { q.Set("org", uuid.NewString()) },
		"foreign_iss":   func(q url.Values, _ canary.Canary) { q.Set("iss", "https://evil.example.test") },
		"idp_error":     func(q url.Values, _ canary.Canary) { q.Set("error", "access_denied") },
		"oversize_code": func(q url.Values, code canary.Canary) { q.Set("code", strings.Repeat(code.Value(2), 100)) },
		// The token endpoint refuses a code it never issued and echoes the
		// code and the verifier in its error body.
		"exchange_refused": func(q url.Values, code canary.Canary) { q.Set("code", code.Value(1)) },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			r := runForLeaks(t, newTestIdP(t), nil, edit)
			if r.err == nil {
				t.Fatal("edited callback was accepted")
			}
			r.check(t)
		})
	}
	t.Run("token_endpoint_unreachable", func(t *testing.T) {
		idp := newTestIdP(t)
		idp.set(func(p *testIdP) { p.discovery["token_endpoint"] = "https://127.0.0.1:1/token" })
		r := runForLeaks(t, idp, nil, nil)
		if r.err == nil {
			t.Fatal("login without a token endpoint was accepted")
		}
		r.check(t)
	})
}

// TestLeakProbeSeesLeaks is the positive control: the same probes and the
// same check catch the material when it is printed on purpose.
func TestLeakProbeSeesLeaks(t *testing.T) {
	idp := newTestIdP(t)
	rp, org, _ := newTestRP(t, idp)
	start, err := rp.Begin(context.Background(), org)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	rest := strings.TrimPrefix(start.Binding, bindingPrefix)
	tok := idp.validToken("n")
	for name, c := range map[string]struct {
		probe canary.Canary
		out   string
	}{
		"binding":           {canary.Of(start.Binding), "cookie=" + start.Binding},
		"binding_remainder": {canary.Of(rest), "handle " + rest},
		"state":             {canary.Of(queryParam(t, start.AuthURL, "state")), start.AuthURL},
		"token":             {canary.Of(tok), fmt.Sprintf("token %q", tok)},
	} {
		if !c.probe.In(c.out) {
			t.Errorf("%s probe is blind", name)
		}
	}
	// The check itself reports a leaking output and a verifier in the URL.
	r := leakRun{
		probes: []canary.Canary{canary.Of(rest), canary.Of("absent-1"), canary.Of("absent-2"), canary.Of("absent-3"),
			canary.Of("absent-4"), canary.Of("verifier-xyz-0123456789")},
		out:     []string{"oidc: invalid_state " + rest},
		authURL: "https://idp.example.test/authorize?code_verifier=verifier-xyz-0123456789",
	}
	if got := len(r.leaks()); got != 2 {
		t.Fatalf("leak check found %d of 2 planted leaks", got)
	}
}
