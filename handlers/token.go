package handlers

import (
	"identify/auth"
	"identify/config"
	"identify/models"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// TokenHandler issues and validates internally-signed JWTs.
type TokenHandler struct {
	registry *auth.Registry
	db       *gorm.DB
	cfg      *config.Config
}

func NewTokenHandler(registry *auth.Registry, db *gorm.DB, cfg *config.Config) *TokenHandler {
	return &TokenHandler{registry: registry, db: db, cfg: cfg}
}

// Issue handles POST /auth.
//
// The client supplies any credential the registry supports via the Authorization
// header (Basic, Bearer JWT for refresh, Google OIDC, etc.). On success an
// HMAC-SHA256 JWT is issued, stored in the credentials table for revocation
// tracking, and returned as JSON.
func (h *TokenHandler) Issue(c *gin.Context) {
	header := c.GetHeader("Authorization")
	if header == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authorization header required"})
		return
	}

	identity, err := h.registry.ResolveFromHeader(c.Request.Context(), header)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}

	jti := uuid.NewString()
	now := time.Now()
	expiry := now.Add(time.Duration(h.cfg.TokenLifetimeSeconds) * time.Second)

	claims := jwt.MapClaims{
		"sub": identity.PrimaryIdentifier,
		"jti": jti,
		"iss": "identify",
		"iat": now.Unix(),
		"exp": expiry.Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(h.cfg.JWTSecret))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to sign token"})
		return
	}

	cred := models.Credential{
		Type:       models.CredentialJWT,
		Value:      jti,
		IdentityID: identity.ID,
		ExpiryAt:   &expiry,
	}
	if err := h.db.Create(&cred).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"token":      signed,
		"token_type": "Bearer",
		"expires_in": h.cfg.TokenLifetimeSeconds,
	})
}

// Validate handles POST /token.
//
// The client supplies a Bearer JWT via the Authorization header. The token is
// validated through the registry (signature, expiry, DB presence). On success
// the resolved identity and its expiry are returned as JSON.
func (h *TokenHandler) Validate(c *gin.Context) {
	header := c.GetHeader("Authorization")
	if header == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authorization header required"})
		return
	}

	identity, err := h.registry.ResolveFromHeader(c.Request.Context(), header)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
		return
	}

	// Look up the credential row to surface the expiry time.
	var expiresAt *time.Time
	var cred models.Credential
	if err := h.db.
		Where("identity_id = ? AND type = ?", identity.ID, models.CredentialJWT).
		Order("expiry_at DESC").
		First(&cred).Error; err == nil {
		expiresAt = cred.ExpiryAt
	}

	c.JSON(http.StatusOK, gin.H{
		"valid":      true,
		"identity":   identity,
		"expires_at": expiresAt,
	})
}
