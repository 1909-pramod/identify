package middleware

import (
	"identify/models"
	"identify/rbac"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func testEnforcer(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	return db
}

func TestAuthzMiddleware_NoIdentity_Returns401(t *testing.T) {
	db := testEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(AuthzMiddleware(enforcer, nil))
	engine.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/test", nil)
	// No identity set → should 401.
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("got %d, want 401", w.Code)
	}
}

func TestAuthzMiddleware_SuperAdmin_PassesThrough(t *testing.T) {
	db := testEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)
	superAdmins := map[string]bool{"alice": true}

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(func(c *gin.Context) {
		c.Set("identity", &models.Identity{PrimaryIdentifier: "alice"})
		c.Next()
	})
	engine.Use(AuthzMiddleware(enforcer, superAdmins))
	engine.GET("/secret", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/secret", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("superadmin: got %d, want 200", w.Code)
	}
}

func TestAuthzMiddleware_Allowed(t *testing.T) {
	db := testEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)

	// Grant viewer GET /me in domain acme.
	_, _ = enforcer.AddPolicy("viewer", "acme", "/me", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("bob", "viewer", "acme")

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(func(c *gin.Context) {
		c.Set("identity", &models.Identity{
			PrimaryIdentifier:   "bob",
			IdentifierGroupName: "acme",
		})
		c.Next()
	})
	engine.Use(AuthzMiddleware(enforcer, nil))
	engine.GET("/me", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("allowed: got %d, want 200", w.Code)
	}
}

func TestAuthzMiddleware_Denied_Returns403(t *testing.T) {
	db := testEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)
	// No policies → all denied.

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(func(c *gin.Context) {
		c.Set("identity", &models.Identity{
			PrimaryIdentifier:   "bob",
			IdentifierGroupName: "acme",
		})
		c.Next()
	})
	engine.Use(AuthzMiddleware(enforcer, nil))
	engine.GET("/secret", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/secret", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("denied: got %d, want 403", w.Code)
	}
}

func TestAuthzMiddleware_EmptyDomain_UsesGlobal(t *testing.T) {
	db := testEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)

	// Policy in "global" domain.
	_, _ = enforcer.AddPolicy("viewer", "global", "/me", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("carol", "viewer", "global")

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(func(c *gin.Context) {
		// IdentifierGroupName is empty → middleware should use "global".
		c.Set("identity", &models.Identity{PrimaryIdentifier: "carol"})
		c.Next()
	})
	engine.Use(AuthzMiddleware(enforcer, nil))
	engine.GET("/me", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("global domain: got %d, want 200", w.Code)
	}
}
