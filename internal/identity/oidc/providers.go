package oidc

import (
	"context"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

// ConfiguredProviders reads each organization's host-managed OIDC settings.
// It reuses the identity repository and does not cache policy changes.
type ConfiguredProviders struct{ Repo *identity.Repo }

func (p ConfiguredProviders) OrgProvider(ctx context.Context, org uuid.UUID) (Provider, error) {
	c, err := p.Repo.ConsoleOIDC(ctx, org)
	if err != nil {
		return Provider{}, ErrLookup
	}
	if !c.Enabled {
		return Provider{}, ErrNotConfigured
	}
	return Provider{Issuer: c.Issuer, ClientID: c.ClientID, SubjectScheme: c.SubjectScheme}, nil
}
