package providers

import (
	"context"
	"errors"
	"identify/models"
	"time"

	"gorm.io/gorm"
)

// SessionProvider handles "Session <token>" Authorization headers.
// Sessions are opaque tokens stored in the credentials table with type=session.
type SessionProvider struct {
	db *gorm.DB
}

func NewSessionProvider(db *gorm.DB) *SessionProvider {
	return &SessionProvider{db: db}
}

func (p *SessionProvider) Name() string { return "session" }

func (p *SessionProvider) Init(_ context.Context) error { return nil }

func (p *SessionProvider) Prefix() string { return "Session " }

func (p *SessionProvider) Resolve(_ context.Context, value string) (*models.Identity, error) {
	var cred models.Credential
	err := p.db.Preload("Identity").
		Where("type = ? AND value = ?", models.CredentialSession, value).
		First(&cred).Error
	if err != nil {
		return nil, errors.New("session not found")
	}
	if cred.ExpiryAt != nil && cred.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("session expired")
	}
	if cred.Identity.ExpiryAt != nil && cred.Identity.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("identity expired")
	}
	return &cred.Identity, nil
}
