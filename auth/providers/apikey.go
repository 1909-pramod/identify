package providers

import (
	"context"
	"errors"
	"identify/models"
	"time"

	"gorm.io/gorm"
)

// APIKeyProvider handles "X-Api-Key: <token>" requests.
// The middleware converts this header into a synthetic "X-Api-Key <token>"
// string before passing it to the registry.
type APIKeyProvider struct {
	db *gorm.DB
}

func NewAPIKeyProvider(db *gorm.DB) *APIKeyProvider {
	return &APIKeyProvider{db: db}
}

func (p *APIKeyProvider) Name() string { return "apikey" }

func (p *APIKeyProvider) Init(_ context.Context) error { return nil }

func (p *APIKeyProvider) Prefix() string { return "X-Api-Key " }

func (p *APIKeyProvider) Resolve(_ context.Context, value string) (*models.Identity, error) {
	var cred models.Credential
	err := p.db.Preload("Identity").
		Where("type = ? AND value = ?", models.CredentialAPIKey, value).
		First(&cred).Error
	if err != nil {
		return nil, errors.New("api key not found")
	}
	if cred.ExpiryAt != nil && cred.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("api key expired")
	}
	if cred.Identity.ExpiryAt != nil && cred.Identity.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("identity expired")
	}
	return &cred.Identity, nil
}
