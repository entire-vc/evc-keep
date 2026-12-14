package identity

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DeviceConnectService is the human-console boundary. No device credential
// crosses it; the string argument to DescribeConnect is the human user code.
type DeviceConnectService interface {
	DescribeConnect(context.Context, Session, string) (DeviceConnectView, error)
	DecideConnect(context.Context, Session, DeviceConnectDecision) error
}

type DeviceConnectView struct {
	RequestID                     uuid.UUID
	SupersedesConnectionID        *uuid.UUID
	Client, Label, Profile, State string
	ExpiresAt                     time.Time
	Choices                       []DeviceConnectChoice
}

type DeviceConnectChoice struct {
	OrgID                   uuid.UUID
	Scope, ConfirmationHash string
}

type DeviceConnectDecision struct {
	RequestID               uuid.UUID
	SupersedesConnectionID  uuid.UUID
	UserCode, Decision      string
	OrgID                   uuid.UUID
	Scope, ConfirmationHash string
}

// ProfileSource and BBPluginTokenIssuer are implemented by the integration
// profile repository. An unavailable issuer must never fall back to IssueTx.
type ProfileSource interface {
	ProfileForPrincipal(context.Context, Principal) (string, error)
}

type BBPluginTokenIssuer interface {
	IssueBBPluginTx(context.Context, pgx.Tx, IssueParams) (IssueResult, error)
}

var (
	ErrDeviceUnavailable = errors.New("identity: device request unavailable")
	ErrDeviceDenied      = errors.New("identity: device decision denied")
	ErrDeviceDecided     = errors.New("identity: device request already decided")
)
