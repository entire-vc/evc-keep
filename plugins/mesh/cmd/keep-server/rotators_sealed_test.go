package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/rotation"
	"github.com/google/uuid"
)

// sealedTokens stands for the sealed service token the server hands the
// plugin (app.RotatorTokenSource): Token returns the active token at call time,
// as svctoken.Store does; an empty one is "nothing sealed". The plugin may not
// import svctoken, so the store itself is proven on the core side.
type sealedTokens struct {
	mu  sync.Mutex
	tok string
}

var errNothingSealed = errors.New("not found")

func (s *sealedTokens) Token(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok == "" {
		return "", errNothingSealed
	}
	return s.tok, nil
}

func sealedStore(_ *testing.T, tok string) *sealedTokens { return &sealedTokens{tok: tok} }

// rotateSealed is what a self-rotation does to the store: the new token is
// the active one from now on.
func rotateSealed(_ *testing.T, s *sealedTokens, tok string) {
	s.mu.Lock()
	s.tok = tok
	s.mu.Unlock()
}

// bearerMesh is a Mesh agent-keys API of one agent that records the bearer of
// every call and accepts only want(); a refused call gets the Authorization
// header echoed back in the body and a header, like a hostile or careless server.
type bearerMesh struct {
	*httptest.Server
	mu     sync.Mutex
	want   string
	seen   []string
	echoed []string
}

func newBearerMesh(t *testing.T, agent, want string) *bearerMesh {
	t.Helper()
	m := &bearerMesh{want: want}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		m.mu.Lock()
		m.seen = append(m.seen, strings.TrimPrefix(auth, "Bearer "))
		ok := m.want != "" && auth == "Bearer "+m.want
		m.mu.Unlock()
		if !ok || !strings.HasPrefix(r.URL.Path, "/api/v1/agents/"+agent+"/keys") {
			body := `{"error":"bad bearer","got":"` + auth + `"}`
			m.mu.Lock()
			m.echoed = append(m.echoed, body)
			m.mu.Unlock()
			w.Header().Set("X-Echo", auth)
			http.Error(w, body, http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"key_id": uuid.NewString(), "api_key": "agk_fake-key-for-tests"})
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{}})
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *bearerMesh) setWant(tok string) {
	m.mu.Lock()
	m.want = tok
	m.mu.Unlock()
}

func (m *bearerMesh) last() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.seen) == 0 {
		return ""
	}
	return m.seen[len(m.seen)-1]
}

// errText is every rendering of err and of its whole unwrap chain.
func errText(err error) string {
	var b strings.Builder
	for e := err; e != nil; e = errors.Unwrap(e) {
		fmt.Fprintf(&b, "%v|%+v|%#v|%s\n", e, e, e, e.Error())
	}
	return b.String()
}

// The sealed service token (a canary) reaches Mesh as the bearer and nothing
// else: not the log, not an error of the start, of the source or of any
// provider call, even when Mesh echoes the header back in its refusal.
func TestRotators_SealedTokenNeverLeaks(t *testing.T) {
	c := canary.New()
	if !c.In("prefix "+c.Value(0)) || !c.In(hex.EncodeToString([]byte(c.Value(0)))) {
		t.Fatal("canary detector is blind; the test proves nothing")
	}
	tok := "ext_" + c.Value(0)
	agent, secretID := uuid.NewString(), uuid.New()
	// Mesh refuses every call and echoes the bearer it got.
	m := newBearerMesh(t, agent, "")
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var errs strings.Builder

	// A start the bindings refuse, with the token sealed and readable.
	setRotateEnv(t, m.URL, "", writeBindings(t, map[string]string{"Alpha": agent}))
	_, err := newRotators(sealedStore(t, tok), logger)
	if err == nil {
		t.Fatal("bad bindings must refuse the start")
	}
	errs.WriteString(errText(err))

	setRotateEnv(t, m.URL, "", writeBindings(t, map[string]string{secretID.String(): agent}))
	src, err := newRotators(sealedStore(t, tok), logger)
	if err != nil || src == nil {
		t.Fatalf("sealed mode refused a good configuration: %v", err)
	}
	ctx := context.Background()
	p, ok, err := src(ctx, uuid.New(), secretID)
	if c.In(errText(err)) {
		t.Fatalf("sealed token leaked into an error of the source: %v", err)
	}
	if err != nil || !ok {
		t.Fatalf("a bound secret must get the Mesh provider: %v %v", ok, err)
	}
	_, err = p.Issue(ctx, rotation.IssueRequest{Subject: secretID.String(), RunID: uuid.New()})
	if err == nil {
		t.Fatal("positive control: a refusing Mesh accepted the issue")
	}
	errs.WriteString(errText(err))
	_, err = p.Check(ctx, uuid.NewString())
	errs.WriteString(errText(err))
	_, _, err = p.Current(ctx, secretID.String())
	errs.WriteString(errText(err))
	errs.WriteString(errText(p.Revoke(ctx, uuid.NewString())))
	fmt.Fprintf(&errs, "%+v %#v", p, p)

	// Positive controls: the token went out as the bearer and came back in
	// the echo, so its absence below is not an absence of traffic.
	if m.last() != tok {
		t.Fatal("positive control: Mesh never saw the sealed token as the bearer")
	}
	if len(m.echoed) == 0 || !c.In(strings.Join(m.echoed, "\n")) {
		t.Fatal("positive control: Mesh did not echo the token back")
	}
	if c.In(errs.String()) {
		t.Fatalf("sealed token leaked into an error:\n%s", errs.String())
	}
	if c.In(logs.String()) {
		t.Fatalf("sealed token leaked into the log:\n%s", logs.String())
	}
}

// The sealed token is read on every call: after a self-rotation the next call
// carries the new bearer, both from a provider built before the rotation and
// from one built after it.
func TestRotators_SealedTokenIsReadPerCall(t *testing.T) {
	agent, secretID := uuid.NewString(), uuid.New()
	first, second := "ext_first-sealed-token", "ext_second-sealed-token" //nolint:gosec // fakes of the in-process stub
	m := newBearerMesh(t, agent, first)
	store := sealedStore(t, first)
	setRotateEnv(t, m.URL, "", writeBindings(t, map[string]string{secretID.String(): agent}))
	src, err := newRotators(store, nil)
	if err != nil || src == nil {
		t.Fatalf("sealed mode refused a good configuration: %v", err)
	}
	ctx := context.Background()
	before, _, err := src(ctx, uuid.New(), secretID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.Issue(ctx, rotation.IssueRequest{Subject: secretID.String(), RunID: uuid.New()}); err != nil || m.last() != first {
		t.Fatalf("first call: %v, bearer %q", err, m.last())
	}

	rotateSealed(t, store, second)
	m.setWant(second)

	after, _, err := src(ctx, uuid.New(), secretID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.Issue(ctx, rotation.IssueRequest{Subject: secretID.String(), RunID: uuid.New()}); err != nil || m.last() != second {
		t.Fatalf("a call after the self-rotation went with the old token: %v, bearer %q", err, m.last())
	}
	if err := before.Revoke(ctx, uuid.NewString()); err != nil || m.last() != second {
		t.Fatalf("a provider built before the self-rotation kept the old token: %v, bearer %q", err, m.last())
	}
}

// Sealed mode is chosen only without a token file and needs a sealed store
// that holds a token; anything less refuses the start, not the first rotation.
func TestRotators_SealedModeRefusesTheStartWithoutAToken(t *testing.T) {
	agent := uuid.NewString()
	bind := writeBindings(t, map[string]string{uuid.NewString(): agent})
	url := "http://127.0.0.1:1"

	setRotateEnv(t, url, "", bind)
	if _, err := newRotators(nil, nil); err == nil {
		t.Fatal("URL and bindings without a token file or a sealed store must refuse the start")
	}
	if _, err := newRotators(sealedStore(t, ""), nil); err == nil {
		t.Fatal("a sealed store without a token must refuse the start")
	}
	setRotateEnv(t, url, "", "")
	if _, err := newRotators(sealedStore(t, "ext_sealed"), nil); err == nil {
		t.Fatal("a URL without bindings must refuse the start, sealed token or not")
	}
	setRotateEnv(t, "", "", bind)
	if _, err := newRotators(sealedStore(t, "ext_sealed"), nil); err == nil {
		t.Fatal("bindings without a URL must refuse the start, sealed token or not")
	}
	// Positive control: the same settings with a sealed token start.
	setRotateEnv(t, url, "", bind)
	if src, err := newRotators(sealedStore(t, "ext_sealed"), nil); err != nil || src == nil {
		t.Fatalf("positive control: sealed mode refused a good configuration: %v", err)
	}
}

// The token file keeps its place for the stand and the testbed: with both a
// file and a sealed store the file's token is the bearer.
func TestRotators_TokenFileWinsOverTheSealedStore(t *testing.T) {
	agent, secretID := uuid.NewString(), uuid.New()
	m := newBearerMesh(t, agent, rotToken)
	setRotateEnv(t, m.URL, writeToken(t, 0o600, rotToken), writeBindings(t, map[string]string{secretID.String(): agent}))
	src, err := newRotators(sealedStore(t, "ext_sealed-not-this-one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, _, err := src(ctx, uuid.New(), secretID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Issue(ctx, rotation.IssueRequest{Subject: secretID.String(), RunID: uuid.New()}); err != nil || m.last() != rotToken {
		t.Fatalf("the token file was not the bearer: %v, bearer %q", err, m.last())
	}
}
