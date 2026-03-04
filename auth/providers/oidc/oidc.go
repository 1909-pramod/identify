package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identify/auth"
	"identify/models"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"gorm.io/gorm"
)

// OIDCProvider handles "Bearer <id-token>" authorization for any OIDC-compliant
// identity provider (Google, Azure AD, Okta, etc.).
//
// The constructor is side-effect free. Init fetches the provider's OpenID
// configuration (JWKS URL, etc.) and is disabled when clientID is empty.
//
// On first successful login the provider automatically creates an Identity
// and a ProviderLink. Subsequent logins resolve via the ProviderLink.
type OIDCProvider struct {
	db       *gorm.DB
	issuer   string
	clientID string
	name     string // label stored in ProviderLink.Provider, e.g. "google"

	verifier *gooidc.IDTokenVerifier // set during Init
}

// NewOIDCProvider returns an unconfigured provider. Call Init (via Registry.Register)
// before use.
func NewOIDCProvider(db *gorm.DB, name, issuer, clientID string) *OIDCProvider {
	return &OIDCProvider{
		db:       db,
		name:     name,
		issuer:   issuer,
		clientID: clientID,
	}
}

// Name returns the provider label used in ENABLED_PROVIDERS (e.g. "google").
func (p *OIDCProvider) Name() string { return p.name }

// Init disables the provider when clientID is empty, otherwise fetches the
// provider's OpenID configuration and sets up token verification.
func (p *OIDCProvider) Init(ctx context.Context) error {
	if p.clientID == "" {
		return auth.ErrDisabled
	}
	provider, err := gooidc.NewProvider(ctx, p.issuer)
	if err != nil {
		return fmt.Errorf("oidc: failed to fetch config for %q: %w", p.name, err)
	}
	p.verifier = provider.Verifier(&gooidc.Config{ClientID: p.clientID})
	return nil
}

func (p *OIDCProvider) Prefix() string { return "Bearer " }

func (p *OIDCProvider) Resolve(ctx context.Context, value string) (*models.Identity, error) {
	// Cheaply check the issuer before making any network calls.
	// If it doesn't match, let the registry try another provider.
	iss, err := peekIssuer(value)
	if err != nil || iss != p.issuer {
		return nil, auth.ErrSkip
	}

	idToken, err := p.verifier.Verify(ctx, value)
	if err != nil {
		return nil, errors.New("invalid OIDC token")
	}

	var claims struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, errors.New("failed to extract token claims")
	}
	if claims.Sub == "" {
		return nil, errors.New("OIDC token missing sub claim")
	}

	identity, err := p.findOrCreateIdentity(claims.Sub, claims.Email)
	if err != nil {
		return nil, err
	}

	if identity.ExpiryAt != nil && identity.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("identity expired")
	}

	return identity, nil
}

// findOrCreateIdentity looks up the ProviderLink for the given external sub.
// If none exists (first login) it creates both the Identity and the link.
func (p *OIDCProvider) findOrCreateIdentity(externalID, email string) (*models.Identity, error) {
	var link models.ProviderLink
	err := p.db.Preload("Identity").
		Where("provider = ? AND external_id = ?", p.name, externalID).
		First(&link).Error
	if err == nil {
		return &link.Identity, nil
	}

	identity := models.Identity{
		PrimaryIdentifier:   email,
		IdentifierGroupType: "oidc",
		IdentifierGroupName: p.name,
	}
	if err := p.db.Create(&identity).Error; err != nil {
		return nil, errors.New("failed to create identity")
	}

	link = models.ProviderLink{
		Provider:   p.name,
		ExternalID: externalID,
		Email:      email,
		IdentityID: identity.ID,
	}
	if err := p.db.Create(&link).Error; err != nil {
		return nil, errors.New("failed to create provider link")
	}

	return &identity, nil
}

// peekIssuer base64-decodes the JWT payload without verifying the signature
// so we can cheaply route to the right provider before doing any crypto work.
func peekIssuer(tokenString string) (string, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", err
	}
	return claims.Issuer, nil
}
