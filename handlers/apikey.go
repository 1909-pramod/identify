package handlers

import (
	"identify/models"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type APIKeyHandler struct {
	db *gorm.DB
}

func NewAPIKeyHandler(db *gorm.DB) *APIKeyHandler {
	return &APIKeyHandler{db: db}
}

// Create handles POST /api-keys.
// Issues a new API key for the calling identity. The token value is returned
// once in the response and is not retrievable again.
// Accepts optional JSON body: {"expires_in": <seconds>}
func (h *APIKeyHandler) Create(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	var body struct {
		ExpiresIn *int `json:"expires_in"`
	}
	_ = c.ShouldBindJSON(&body)

	token := uuid.NewString()
	var expiryAt *time.Time
	if body.ExpiresIn != nil {
		t := time.Now().Add(time.Duration(*body.ExpiresIn) * time.Second)
		expiryAt = &t
	}

	cred := models.Credential{
		Type:       models.CredentialAPIKey,
		Value:      token,
		IdentityID: identity.ID,
		ExpiryAt:   expiryAt,
	}
	if err := h.db.Create(&cred).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create api key"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":         cred.ID,
		"token":      token,
		"expires_at": expiryAt,
		"created_at": cred.CreatedAt,
	})
}

// List handles GET /api-keys.
// Returns all API keys belonging to the calling identity. Token values are
// not included — only metadata (ID, created/expiry timestamps).
func (h *APIKeyHandler) List(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	var creds []models.Credential
	if err := h.db.
		Select("id, created_at, expiry_at").
		Where("identity_id = ? AND type = ?", identity.ID, models.CredentialAPIKey).
		Order("created_at DESC").
		Find(&creds).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list api keys"})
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

// Revoke handles DELETE /api-keys/:id.
// Deletes the API key, scoped to the calling identity to prevent cross-user deletion.
func (h *APIKeyHandler) Revoke(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}

	result := h.db.
		Where("id = ? AND identity_id = ? AND type = ?", id, identity.ID, models.CredentialAPIKey).
		Delete(&models.Credential{})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke api key"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "api key not found"})
		return
	}
	c.Status(http.StatusNoContent)
}
