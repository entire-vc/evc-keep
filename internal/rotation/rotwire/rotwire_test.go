package rotwire

import (
	"context"
	"testing"

	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

const carrierID = "00000000-0000-4000-8000-000000000001"

// The layout of the old version during a rollback must not reuse the layout's
// request id: the deployment store would answer with the finished layout of the
// new version and nothing would be put back.
func TestRollbackDeployIsARequestOfItsOwn(t *testing.T) {
	run := uuid.New()
	plain := deployRequestID(context.Background(), run, carrierID)
	back := deployRequestID(rotation.WithRollback(context.Background()), run, carrierID)
	if plain == back {
		t.Fatal("a rollback layout reuses the id of the layout it undoes")
	}
	if again := deployRequestID(rotation.WithRollback(context.Background()), run, carrierID); again != back {
		t.Fatal("the rollback layout id is not stable, a resumed run would submit it twice")
	}
	if other := deployRequestID(rotation.WithRollback(context.Background()), run, "00000000-0000-4000-8000-000000000002"); other == back {
		t.Fatal("two carriers share a rollback layout id")
	}
	if plain != uuid.NewSHA1(run, []byte("deploy/"+carrierID)).String() {
		t.Fatal("the id of an ordinary layout changed; runs in flight would lay out again")
	}
}

// The read-back of a rollback is pinned to the old version; an ordinary one is
// not pinned and keeps its id.
func TestRollbackVerifyIsPinnedToTheVersionPutBack(t *testing.T) {
	run := uuid.New()
	id, pin := verifyRequestID(context.Background(), run, "2")
	if pin != "" || id != uuid.NewSHA1(run, []byte("verify")).String() {
		t.Fatal("an ordinary verification changed")
	}
	rid, rpin := verifyRequestID(rotation.WithRollback(context.Background()), run, "1")
	if rpin != "1" || rid == id {
		t.Fatal("the rollback verification is not pinned to the old version or reuses the id")
	}
}

// Only a rollback layout carries the marker that gives it headroom above the
// hourly limit; a forward layout never does.
func TestDeployRequestMarksOnlyTheRollbackLayout(t *testing.T) {
	ref := rotation.Ref{OrgID: uuid.New(), SecretID: uuid.New()}
	if deployRequest(context.Background(), ref, secretFacts{}, carriers.Carrier{}, "r", runnerproto.Target{}).Rollback {
		t.Fatal("a forward layout was marked as a rollback")
	}
	if !deployRequest(rotation.WithRollback(context.Background()), ref, secretFacts{}, carriers.Carrier{}, "r", runnerproto.Target{}).Rollback {
		t.Fatal("a rollback layout was not marked")
	}
}

// Forward-only retries after attempt 1 fails must issue a distinct deployment
// request ID so the idempotent deployments store does not replay attempt 1's failure.
func TestForwardOnlyDeployRetriesIssueDistinctRequestIDs(t *testing.T) {
	run := uuid.New()
	req1 := deployRequestID(rotation.WithDeployAttempt(context.Background(), 1), run, carrierID)
	reqUnset := deployRequestID(context.Background(), run, carrierID)
	if req1 != reqUnset {
		t.Fatalf("attempt 1 (%s) must match unset attempt (%s) for in-flight compatibility", req1, reqUnset)
	}
	req2 := deployRequestID(rotation.WithDeployAttempt(context.Background(), 2), run, carrierID)
	req3 := deployRequestID(rotation.WithDeployAttempt(context.Background(), 3), run, carrierID)
	reqRB := deployRequestID(rotation.WithRollback(rotation.WithDeployAttempt(context.Background(), 2)), run, carrierID)

	if req2 == req1 || req3 == req1 || req3 == req2 {
		t.Fatalf("retry request IDs collided: try1=%s try2=%s try3=%s", req1, req2, req3)
	}
	if reqRB == req1 || reqRB == req2 || reqRB == req3 {
		t.Fatalf("rollback request ID collided with forward deploy ID: rb=%s", reqRB)
	}
	if again := deployRequestID(rotation.WithDeployAttempt(context.Background(), 2), run, carrierID); again != req2 {
		t.Fatalf("attempt 2 request ID is not deterministic: %s != %s", again, req2)
	}

	// Simulate an idempotent request store: attempt 1 fails and locks its reqID,
	// attempt 2 arrives with a fresh reqID and succeeds.
	seen := map[string]bool{}
	submit := func(attempt int) error {
		ctx := rotation.WithDeployAttempt(context.Background(), attempt)
		id := deployRequestID(ctx, run, carrierID)
		if failed, ok := seen[id]; ok && failed {
			return ErrRefused
		}
		if attempt == 1 {
			seen[id] = true
			return ErrRefused
		}
		seen[id] = false
		return nil
	}
	if err := submit(1); err == nil {
		t.Fatal("attempt 1 should fail")
	}
	if err := submit(2); err != nil {
		t.Fatalf("attempt 2 failed unexpectedly: %v", err)
	}
}
