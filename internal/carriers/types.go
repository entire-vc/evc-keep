// Package carriers keeps a tenant-scoped registry of approved deployment
// destinations. It never imports or holds secret values.
package carriers

import (
	"context"
	"errors"
	"time"

	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

var (
	ErrNotFound    = errors.New("carriers: secret not found")
	ErrMetadata    = errors.New("carriers: metadata not approved")
	ErrFingerprint = errors.New("carriers: fingerprint rejected")
	ErrDeployment  = errors.New("carriers: deployment not confirmed")
	ErrInternal    = errors.New("carriers: database operation failed")
	// ErrApprovalRequired: retiring a carrier of a prod secret waits for a
	// second human admin; the frozen request has been stored.
	ErrApprovalRequired = errors.New("carriers: retire approval required")
	// ErrApprovalRefused: the retire approval of this request id was
	// rejected or expired; nothing changed.
	ErrApprovalRefused = errors.New("carriers: retire approval refused")
	// ErrConflict: the request id names another carrier or requester.
	ErrConflict = errors.New("carriers: request id already used")
)

type State string

const (
	Registered State = "registered"
	Stale      State = "stale"
	Unknown    State = "unknown"
	// Retired: a human admin took the destination out of management. The
	// row and its history stay; it is skipped by verify, rotation and
	// deployment, and discovery reports its file as sprawl.
	Retired State = "retired"
)

// Metadata identifies an approved destination. TargetField distinguishes
// two secret slots within the same file. HealthcheckRef is an approved
// check identifier, never a command, URL with credentials, or check output.
type Metadata struct {
	Host           string
	TargetKind     runnerproto.TargetKind
	TargetPath     string
	TargetField    string
	Consumer       string
	HealthcheckRef string
}

// MetadataPolicy must compare the complete descriptor with a destination
// approved for this org and secret (for example, a server-held deployment
// plan). Merely accepting syntactically valid strings is not sufficient:
// an injected value can look exactly like a valid path or consumer name.
// Policies must not log inputs and must honor the supplied context. Callers
// must supply a bounded context deadline: approval runs while the catalog
// secret and version locks are held. Cancellation must stop policy work;
// an unbounded or context-ignoring policy can block catalog operations.
type MetadataPolicy interface {
	Approved(context.Context, uuid.UUID, uuid.UUID, Metadata) (bool, error)
}

// Registration is trusted control-plane metadata, never a request body.
// Org is deliberately absent: it is a separate authenticated argument.
type Registration struct {
	SecretID uuid.UUID
	Version  string
	Metadata
	LastFP string
	// EvidenceAt is when the deployment job proving the registration was
	// requested. A retired carrier of the place comes back only on evidence
	// requested after its retire; the zero time revives nothing.
	EvidenceAt time.Time
}

// Carrier is an internal persistence record, not an API response DTO.
// Public adapters must select the closed response fields explicitly.
type Carrier struct {
	ID       uuid.UUID
	OrgID    uuid.UUID
	SecretID uuid.UUID
	Version  string
	Metadata
	LastFP string
	// Adoption stores its enrolled runner and one-use receipt. Deployment
	// provenance derives RunnerID from the completed deployment as before.
	Provenance       string
	AttestationJobID uuid.UUID
	RunnerID         uuid.UUID
	State            State
	CreatedAt        time.Time
	UpdatedAt        time.Time
	LastVerifiedAt   *time.Time
	RetiredAt        *time.Time
}

// DeploymentHook is invoked by the orchestrator only after an authenticated
// runner result has passed the signed job/version/fingerprint checks.
// Binding it into the orchestrator is intentionally separate from storage.
type DeploymentHook interface {
	OnDeployed(context.Context, uuid.UUID, Registration, runnerproto.Result) error
}
