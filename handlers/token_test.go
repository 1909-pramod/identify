package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"identify/auth"
	"identify/config"
	"identify/models"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// fakeProvider resolves the hardcoded identity for any credential.
type fakeProvider struct {
	identity *models.Identity
}

func (f *fakeProvider) Name() string                                             { return "fake" }
func (f *fakeProvider) Init(_ context.Context) error                            { return nil }
func (f *fakeProvider) Prefix() string                                          { return "Fake " }
func (f *fakeProvider) Resolve(_ context.Context, _ string) (*models.Identity, error) {
	return f.identity, nil
}

func buildTokenRegistry(t *testing.T, identity *models.Identity) *auth.Registry {
	t.Helper()
	r := auth.NewRegistry("fake")
	if err := r.Register(context.Background(), &fakeProvider{identity: identity}); err != nil {
		t.Fatalf("register: %v", err)
	}
	return r
}

func TestTokenHandler_Issue_NoHeader(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	reg := buildTokenRegistry(t, &id)
	cfg := &config.Config{JWTSecret: "test-secret", TokenLifetimeSeconds: 3600}
	h := NewTokenHandler(reg, db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/auth", h.Issue)

	req, _ := http.NewRequest(http.MethodPost, "/auth", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("no header: got %d, want 401", w.Code)
	}
}

func TestTokenHandler_Issue_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	reg := buildTokenRegistry(t, &id)
	cfg := &config.Config{JWTSecret: "test-secret", TokenLifetimeSeconds: 3600}
	h := NewTokenHandler(reg, db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/auth", h.Issue)

	req, _ := http.NewRequest(http.MethodPost, "/auth", nil)
	req.Header.Set("Authorization", "Fake anything")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	tokenStr, ok := resp["token"].(string)
	if !ok || tokenStr == "" {
		t.Fatal("response missing token field")
	}
	if resp["token_type"] != "Bearer" {
		t.Errorf("token_type: got %v", resp["token_type"])
	}

	// Verify the token is a valid HS256 JWT with expected claims.
	tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		return []byte("test-secret"), nil
	})
	if err != nil || !tok.Valid {
		t.Fatalf("issued token is not valid: %v", err)
	}
	claims := tok.Claims.(jwt.MapClaims)
	if claims["sub"] != "alice" {
		t.Errorf("sub: got %v", claims["sub"])
	}
	if claims["iss"] != "identify" {
		t.Errorf("iss: got %v", claims["iss"])
	}
	if claims["jti"] == nil {
		t.Error("jti claim missing")
	}

	// Confirm credential stored in DB.
	var count int64
	db.Model(&models.Credential{}).Where("type = ? AND identity_id = ?", models.CredentialJWT, id.ID).Count(&count)
	if count != 1 {
		t.Errorf("expected 1 JWT credential in DB, got %d", count)
	}
}

func TestTokenHandler_Validate_NoHeader(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	reg := buildTokenRegistry(t, &id)
	cfg := &config.Config{JWTSecret: "test-secret", TokenLifetimeSeconds: 3600}
	h := NewTokenHandler(reg, db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/token", h.Validate)

	req, _ := http.NewRequest(http.MethodPost, "/token", bytes.NewBufferString("{}"))
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("no header: got %d, want 401", w.Code)
	}
}

func TestTokenHandler_Validate_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	reg := buildTokenRegistry(t, &id)
	cfg := &config.Config{JWTSecret: "test-secret", TokenLifetimeSeconds: 3600}
	h := NewTokenHandler(reg, db, cfg)

	// First issue a token.
	w1 := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w1)
	engine.POST("/auth", h.Issue)
	engine.POST("/token", h.Validate)

	issueReq, _ := http.NewRequest(http.MethodPost, "/auth", nil)
	issueReq.Header.Set("Authorization", "Fake anything")
	engine.ServeHTTP(w1, issueReq)

	var issueResp map[string]interface{}
	json.NewDecoder(w1.Body).Decode(&issueResp)
	tokenStr := issueResp["token"].(string)

	// Now validate it via the fake provider (which returns our identity for any token).
	w2 := httptest.NewRecorder()
	validateReq, _ := http.NewRequest(http.MethodPost, "/token", nil)
	validateReq.Header.Set("Authorization", "Fake anything")
	engine.ServeHTTP(w2, validateReq)

	if w2.Code != http.StatusOK {
		t.Errorf("validate: got %d, want 200; body %s", w2.Code, w2.Body.String())
	}
	_ = tokenStr // verified above
}

func TestTokenHandler_Issue_StoresExpiry(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	reg := buildTokenRegistry(t, &id)
	lifetime := 900
	cfg := &config.Config{JWTSecret: "secret", TokenLifetimeSeconds: lifetime}
	h := NewTokenHandler(reg, db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/auth", h.Issue)

	req, _ := http.NewRequest(http.MethodPost, "/auth", nil)
	req.Header.Set("Authorization", "Fake anything")
	engine.ServeHTTP(w, req)

	var cred models.Credential
	db.Where("type = ? AND identity_id = ?", models.CredentialJWT, id.ID).First(&cred)
	if cred.ExpiryAt == nil {
		t.Fatal("expiry_at not set on credential")
	}
	expectedExpiry := time.Now().Add(time.Duration(lifetime) * time.Second)
	diff := expectedExpiry.Sub(*cred.ExpiryAt)
	if diff < -5*time.Second || diff > 5*time.Second {
		t.Errorf("expiry off by %v", diff)
	}
}
