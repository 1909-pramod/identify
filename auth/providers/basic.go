package providers

import (
	"context"
	"encoding/base64"
	"errors"
	"identify/models"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// BasicProvider handles "Basic <base64(username:password)>" authorization.
//
// Credentials are stored with:
//   - Value  = username
//   - Secret = bcrypt hash of the password
type BasicProvider struct {
	db *gorm.DB
}

func NewBasicProvider(db *gorm.DB) *BasicProvider {
	return &BasicProvider{db: db}
}

func (p *BasicProvider) Name() string { return "basic" }

// Init always enables Basic auth — no external config required.
func (p *BasicProvider) Init(_ context.Context) error {
	return nil
}

func (p *BasicProvider) Prefix() string { return "Basic " }

func (p *BasicProvider) Resolve(_ context.Context, value string) (*models.Identity, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("invalid basic auth encoding")
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return nil, errors.New("invalid basic auth format: expected username:password")
	}
	username, password := parts[0], parts[1]

	var cred models.Credential
	err = p.db.Preload("Identity").
		Where("type = ? AND value = ?", models.CredentialBasic, username).
		First(&cred).Error
	if err != nil {
		return nil, errors.New("credential not found")
	}

	if cred.ExpiryAt != nil && cred.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("credential expired")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(cred.Secret), []byte(password)); err != nil {
		return nil, errors.New("invalid password")
	}

	return &cred.Identity, nil
}
