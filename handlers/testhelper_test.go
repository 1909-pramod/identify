package handlers

import (
	"identify/models"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// testDB returns an in-memory SQLite database with all models migrated.
func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	if err := db.AutoMigrate(&models.Identity{}, &models.Credential{}, &models.ProviderLink{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// seedIdentity creates an Identity row and returns it.
func seedIdentity(t *testing.T, db *gorm.DB, identifier string) models.Identity {
	t.Helper()
	id := models.Identity{PrimaryIdentifier: identifier}
	if err := db.Create(&id).Error; err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	return id
}

// injectIdentity returns a Gin middleware that injects the given identity
// into the request context (simulating AuthMiddleware for handler tests).
func injectIdentity(identity *models.Identity) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set("identity", identity)
		c.Next()
	}
}
