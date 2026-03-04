package handlers

import (
	"identify/config"
	"identify/models"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type SessionHandler struct {
	db  *gorm.DB
	cfg *config.Config
}

func NewSessionHandler(db *gorm.DB, cfg *config.Config) *SessionHandler {
	return &SessionHandler{db: db, cfg: cfg}
}

// Create handles POST /sessions.
// Issues a new session token for the calling identity. Expiry is set from
// TOKEN_LIFETIME_SECONDS config. The token value is returned once only.
func (h *SessionHandler) Create(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	token := uuid.NewString()
	expiry := time.Now().Add(time.Duration(h.cfg.TokenLifetimeSeconds) * time.Second)

	cred := models.Credential{
		Type:       models.CredentialSession,
		Value:      token,
		IdentityID: identity.ID,
		ExpiryAt:   &expiry,
	}
	if err := h.db.Create(&cred).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create session"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":         cred.ID,
		"token":      token,
		"expires_at": expiry,
		"created_at": cred.CreatedAt,
	})
}

// List handles GET /sessions.
// Returns all sessions belonging to the calling identity. Token values are
// not included — only metadata (ID, created/expiry timestamps).
func (h *SessionHandler) List(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	var creds []models.Credential
	if err := h.db.
		Select("id, created_at, expiry_at").
		Where("identity_id = ? AND type = ?", identity.ID, models.CredentialSession).
		Order("created_at DESC").
		Find(&creds).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list sessions"})
		return
	}

	type item struct {
		ID        uint       `json:"id"`
		CreatedAt time.Time  `json:"created_at"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	out := make([]item, len(creds))
	for i, cr := range creds {
		out[i] = item{ID: cr.ID, CreatedAt: cr.CreatedAt, ExpiresAt: cr.ExpiryAt}
	}
	c.JSON(http.StatusOK, out)
}

// Revoke handles DELETE /sessions/:id.
// Deletes the session, scoped to the calling identity to prevent cross-user deletion.
func (h *SessionHandler) Revoke(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}

	result := h.db.
		Where("id = ? AND identity_id = ? AND type = ?", id, identity.ID, models.CredentialSession).
		Delete(&models.Credential{})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke session"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
		return
	}
	c.Status(http.StatusNoContent)
}
