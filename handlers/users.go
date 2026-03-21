package handlers

import (
	"errors"
	"identify/models"
	"net/http"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type UserHandler struct {
	db              *gorm.DB
	internalSecret  string
}

func NewUserHandler(db *gorm.DB, internalSecret string) *UserHandler {
	return &UserHandler{db: db, internalSecret: internalSecret}
}

// internalAuth checks the X-Internal-Token header matches the configured secret.
func (h *UserHandler) internalAuth(c *gin.Context) bool {
	if h.internalSecret == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "internal API not configured"})
		return false
	}
	if c.GetHeader("X-Internal-Token") != h.internalSecret {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return false
	}
	return true
}

// Create handles POST /internal/users.
// Creates an Identity + basic-auth Credential. Protected by X-Internal-Token.
// Body: {"email": "user@example.com", "password": "plaintext"}
func (h *UserHandler) Create(c *gin.Context) {
	if !h.internalAuth(c) {
		return
	}

	var body struct {
		Email    string `json:"email" binding:"required"`
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "email and password are required"})
		return
	}

	// Check for duplicate.
	var existing models.Identity
	err := h.db.Where("primary_identifier = ?", body.Email).First(&existing).Error
	if err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "user already exists"})
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to hash password"})
		return
	}

	identity := models.Identity{PrimaryIdentifier: body.Email}
	if err := h.db.Create(&identity).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create identity"})
		return
	}

	cred := models.Credential{
		Type:       models.CredentialBasic,
		Value:      body.Email,
		Secret:     string(hash),
		IdentityID: identity.ID,
	}
	if err := h.db.Create(&cred).Error; err != nil {
		// Roll back the identity to avoid orphans.
		h.db.Delete(&identity)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create credential"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":       identity.ID,
		"username": identity.PrimaryIdentifier,
	})
}
