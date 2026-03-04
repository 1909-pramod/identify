package providers

import (
	"context"
	"errors"
	"fmt"
	"identify/auth"
	"identify/models"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

// JWTProvider handles "Bearer <token>" authorization for internally-issued
// HMAC-SHA256 signed JWTs.
//
// Disabled (ErrDisabled) when JWT_SECRET is empty.
// If the token uses a non-HMAC signing method (e.g. RS256 from Google OIDC),
// ErrSkip is returned so the Registry can fall through to the OIDC provider.
type JWTProvider struct {
	db     *gorm.DB
	secret string // raw secret stored at construction, converted to []byte in Init
	key    []byte // set during Init
}

func NewJWTProvider(db *gorm.DB, secret string) *JWTProvider {
	return &JWTProvider{db: db, secret: secret}
}

func (p *JWTProvider) Name() string { return "jwt" }

// Init disables the provider when no secret is configured.
func (p *JWTProvider) Init(_ context.Context) error {
	if p.secret == "" {
		return auth.ErrDisabled
	}
	p.key = []byte(p.secret)
	return nil
}

func (p *JWTProvider) Prefix() string { return "Bearer " }

func (p *JWTProvider) Resolve(_ context.Context, value string) (*models.Identity, error) {
	token, err := jwt.Parse(value, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			// RS256 or other algorithm — likely an OIDC token, not ours.
			return nil, fmt.Errorf("%w: unexpected signing method %v", auth.ErrSkip, t.Header["alg"])
		}
		return p.key, nil
	})
	if err != nil {
		if errors.Is(err, auth.ErrSkip) {
			return nil, auth.ErrSkip
		}
		return nil, errors.New("invalid or expired token")
	}
	if !token.Valid {
		return nil, errors.New("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid token claims")
	}

	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, errors.New("token missing sub claim")
	}

	// Tokens issued by /token carry a jti claim and are tracked in the
	// credentials table, enabling expiry and future revocation.
	// Tokens without jti fall back to subject lookup for backward compat.
	if jti, _ := claims["jti"].(string); jti != "" {
		return p.resolveByJTI(jti)
	}
	return p.resolveBySubject(sub)
}

// resolveByJTI looks up a stored credential by its JWT ID and returns the
// associated Identity. Allows expiry enforcement and revocation via DB.
func (p *JWTProvider) resolveByJTI(jti string) (*models.Identity, error) {
	var cred models.Credential
	err := p.db.Preload("Identity").
		Where("type = ? AND value = ?", models.CredentialJWT, jti).
		First(&cred).Error
	if err != nil {
		return nil, errors.New("token not found or revoked")
	}
	if cred.ExpiryAt != nil && cred.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("token expired")
	}
	if cred.Identity.ExpiryAt != nil && cred.Identity.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("identity expired")
	}
	return &cred.Identity, nil
}

// resolveBySubject looks up an Identity directly by its PrimaryIdentifier.
// Used for tokens issued before jti tracking was introduced.
func (p *JWTProvider) resolveBySubject(sub string) (*models.Identity, error) {
	var identity models.Identity
	if err := p.db.Where("primary_identifier = ?", sub).First(&identity).Error; err != nil {
		return nil, errors.New("identity not found")
	}
	if identity.ExpiryAt != nil && identity.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("identity expired")
	}
	return &identity, nil
}
