// Package integration tests the full request-response lifecycle of the
// identify service: real Gin router, real registry, real middleware, and an
// in-memory SQLite database. No process boundary is crossed — tests spin up
// an engine in-process and drive it with httptest.NewRecorder.
package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identify/auth"
	"identify/auth/providers"
	"identify/config"
	"identify/handlers"
	"identify/middleware"
	"identify/models"
	"identify/rbac"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// ── Database helpers ──────────────────────────────────────────────────────────

// testDB returns a fresh in-memory SQLite database with all models migrated.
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

// testRBACDB returns a named shared-cache in-memory SQLite database.
// gorm-adapter's SavePolicy opens a second connection internally, so a plain
// ":memory:" DB won't work for RBAC tests — all connections must share state.
func testRBACDB(t *testing.T) *gorm.DB {
	t.Helper()
	// Sanitise t.Name() — slashes are valid in test names but not in DSNs.
	safeName := fmt.Sprintf("%x", []byte(t.Name()))
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", safeName)
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open rbac db: %v", err)
	}
	if err := db.AutoMigrate(&models.Identity{}, &models.Credential{}, &models.ProviderLink{}); err != nil {
		t.Fatalf("migrate rbac db: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := db.DB()
		sqlDB.Close()
	})
	return db
}

// ── Server builder ────────────────────────────────────────────────────────────

// serverOpts configures buildServer.
type serverOpts struct {
	enabledProviders string
	jwtSecret        string
	rbacEnabled      bool
	rbacMatchMode    string
	superAdmins      map[string]bool
	// db overrides the auto-created DB; pass testRBACDB(t) when RBAC is
	// enabled because gorm-adapter needs a shared-cache connection.
	db *gorm.DB
}

// buildServer constructs a complete Gin engine wired the same way as main.go.
// Returns the engine, the database, and the Casbin enforcer (nil when RBAC
// is disabled).
func buildServer(t *testing.T, opts serverOpts) (*gin.Engine, *gorm.DB, *casbin.Enforcer) {
	t.Helper()

	db := opts.db
	if db == nil {
		db = testDB(t)
	}
	secret := opts.jwtSecret
	if secret == "" {
		secret = "integration-test-secret-32-bytes!!"
	}

	cfg := &config.Config{
		EnabledProviders:     opts.enabledProviders,
		JWTSecret:            secret,
		TokenLifetimeSeconds: 3600,
		RBACEnabled:          opts.rbacEnabled,
		RBACSuperAdmins:      opts.superAdmins,
		RBACMatchMode:        opts.rbacMatchMode,
	}

	ctx := context.Background()
	registry := auth.NewRegistry(cfg.EnabledProviders)

	for _, p := range []auth.Provider{
		providers.NewJWTProvider(db, cfg.JWTSecret),
		providers.NewBasicProvider(db),
		providers.NewAPIKeyProvider(db),
		providers.NewSessionProvider(db),
	} {
		if err := registry.Register(ctx, p); err != nil {
			t.Fatalf("register provider: %v", err)
		}
	}
	if err := registry.Ready(); err != nil {
		t.Fatalf("registry not ready: %v", err)
	}

	tokenHandler := handlers.NewTokenHandler(registry, db, cfg)
	apiKeyHandler := handlers.NewAPIKeyHandler(db)
	sessionHandler := handlers.NewSessionHandler(db, cfg)

	r := gin.New()
	r.POST("/auth", tokenHandler.Issue)
	r.POST("/token", tokenHandler.Validate)

	protected := r.Group("/")
	protected.Use(middleware.AuthMiddleware(registry))

	var enforcer *casbin.Enforcer
	if cfg.RBACEnabled {
		var err error
		mm := rbac.MatchMode(cfg.RBACMatchMode)
		if mm == "" {
			mm = rbac.MatchExact
		}
		enforcer, err = rbac.NewEnforcer(db, mm)
		if err != nil {
			t.Fatalf("rbac enforcer: %v", err)
		}
		protected.Use(middleware.AuthzMiddleware(enforcer, cfg.RBACSuperAdmins))

		rbacHandler := handlers.NewRBACHandler(enforcer)
		protected.POST("/rbac/roles", rbacHandler.AssignRole)
		protected.DELETE("/rbac/roles", rbacHandler.RemoveRole)
		protected.POST("/rbac/permissions", rbacHandler.AddPermission)
		protected.DELETE("/rbac/permissions", rbacHandler.RemovePermission)
		protected.GET("/rbac/users/:id/roles", rbacHandler.GetUserRoles)
		protected.GET("/rbac/roles/:role/permissions", rbacHandler.GetRolePermissions)
		protected.POST("/rbac/check", rbacHandler.Check)
	}

	meHandler := handlers.NewMeHandler(enforcer, cfg.RBACSuperAdmins)
	protected.GET("/me", meHandler.Get)
	protected.POST("/api-keys", apiKeyHandler.Create)
	protected.GET("/api-keys", apiKeyHandler.List)
	protected.DELETE("/api-keys/:id", apiKeyHandler.Revoke)
	protected.POST("/sessions", sessionHandler.Create)
	protected.GET("/sessions", sessionHandler.List)
	protected.DELETE("/sessions/:id", sessionHandler.Revoke)

	return r, db, enforcer
}

// ── Seed helpers ──────────────────────────────────────────────────────────────

func seedIdentity(t *testing.T, db *gorm.DB, identifier string) models.Identity {
	t.Helper()
	id := models.Identity{PrimaryIdentifier: identifier}
	if err := db.Create(&id).Error; err != nil {
		t.Fatalf("seed identity %q: %v", identifier, err)
	}
	return id
}

func seedBasicCredential(t *testing.T, db *gorm.DB, username, password string) models.Identity {
	t.Helper()
	id := seedIdentity(t, db, username)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := db.Create(&models.Credential{
		Type:       models.CredentialBasic,
		Value:      username,
		Secret:     string(hash),
		IdentityID: id.ID,
	}).Error; err != nil {
		t.Fatalf("seed basic credential: %v", err)
	}
	return id
}

func seedAPIKeyCredential(t *testing.T, db *gorm.DB, identifier, token string) models.Identity {
	t.Helper()
	id := seedIdentity(t, db, identifier)
	if err := db.Create(&models.Credential{
		Type:       models.CredentialAPIKey,
		Value:      token,
		IdentityID: id.ID,
	}).Error; err != nil {
		t.Fatalf("seed apikey credential: %v", err)
	}
	return id
}

func seedSessionCredential(t *testing.T, db *gorm.DB, identifier, token string) models.Identity {
	t.Helper()
	id := seedIdentity(t, db, identifier)
	if err := db.Create(&models.Credential{
		Type:       models.CredentialSession,
		Value:      token,
		IdentityID: id.ID,
	}).Error; err != nil {
		t.Fatalf("seed session credential: %v", err)
	}
	return id
}

// seedJWTCredential seeds an Identity and a tracked JWT Credential, returning
// both the identity and the signed token string ready for use in requests.
func seedJWTCredential(t *testing.T, db *gorm.DB, identifier, secret string) (models.Identity, string) {
	t.Helper()
	id := seedIdentity(t, db, identifier)
	jti := uuid.NewString()
	expiry := time.Now().Add(time.Hour)

	if err := db.Create(&models.Credential{
		Type:       models.CredentialJWT,
		Value:      jti,
		IdentityID: id.ID,
		ExpiryAt:   &expiry,
	}).Error; err != nil {
		t.Fatalf("seed JWT credential: %v", err)
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": identifier,
		"jti": jti,
		"iss": "identify",
		"iat": time.Now().Unix(),
		"exp": expiry.Unix(),
	})
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return id, signed
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

// get sends a GET request with optional headers and returns the recorder.
func get(engine *gin.Engine, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// post sends a POST request with a JSON body and optional Authorization header.
func post(engine *gin.Engine, path string, body map[string]any, authHeader string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// del sends a DELETE request with an optional Authorization header.
func del(engine *gin.Engine, path, authHeader string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, path, nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// basicHeader encodes username:password as a Basic Authorization header value.
func basicHeader(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

// decodeJSON unmarshals the response body into v.
func decodeJSON(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.NewDecoder(w.Body).Decode(v); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", w.Code, err, w.Body.String())
	}
}
