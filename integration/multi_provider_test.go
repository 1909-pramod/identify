package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"

	"identify/auth"
	"identify/auth/providers"
	oidcprovider "identify/auth/providers/oidc"
	"identify/config"
	"identify/handlers"
	"identify/middleware"
)

// ── Fake OIDC server (local to this file) ────────────────────────────────────
// The oidc package's fakeOIDCServer lives in package oidc (test-only). We
// replicate the minimal behaviour here so the integration package can create
// a fake IdP without crossing package boundaries.

const integrationFakeKeyID = "integ-key-1"

type integrationFakeOIDC struct {
	url string
	key *rsa.PrivateKey
	srv *httptest.Server
}

func newFakeOIDCServerForIntegration(t *testing.T) *integrationFakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	f := &integrationFakeOIDC{key: key}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                                f.url,
			"jwks_uri":                              f.url + "/keys",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		pub := &key.PublicKey
		n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		keyset := map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": integrationFakeKeyID, "alg": "RS256", "use": "sig", "n": n, "e": e},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(keyset)
	})
	f.srv = httptest.NewServer(mux)
	f.url = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

func (f *integrationFakeOIDC) signToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = f.url
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = time.Now().Unix()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = integrationFakeKeyID
	signed, err := tok.SignedString(f.key)
	if err != nil {
		t.Fatalf("sign OIDC token: %v", err)
	}
	return signed
}

// ── Server builder with OIDC ──────────────────────────────────────────────────

// buildServerWithOIDC constructs a server with jwt + an OIDC provider pointing
// at the given fake IdP. This exercises Bearer prefix sharing between the
// internal JWT provider (HS256) and an OIDC provider (RS256).
//
// Registration order mirrors main.go: JWT first so it is tried before OIDC.
// RS256 tokens cause JWT to return ErrSkip → OIDC picks them up.
func buildServerWithOIDC(
	t *testing.T,
	db *gorm.DB,
	oidcIssuer, oidcClientID string,
) *gin.Engine {
	t.Helper()

	cfg := &config.Config{
		EnabledProviders:     "jwt,test-oidc",
		JWTSecret:            testJWTSecret,
		TokenLifetimeSeconds: 3600,
	}

	ctx := context.Background()
	registry := auth.NewRegistry(cfg.EnabledProviders)

	jwtP := providers.NewJWTProvider(db, cfg.JWTSecret)
	if err := registry.Register(ctx, jwtP); err != nil {
		t.Fatalf("register jwt: %v", err)
	}

	oidcP := oidcprovider.NewOIDCProvider(db, "test-oidc", oidcIssuer, oidcClientID)
	if err := registry.Register(ctx, oidcP); err != nil {
		t.Fatalf("register test-oidc: %v", err)
	}

	if err := registry.Ready(); err != nil {
		t.Fatalf("registry not ready: %v", err)
	}

	tokenHandler := handlers.NewTokenHandler(registry, db, cfg)
	r := gin.New()
	r.POST("/auth", tokenHandler.Issue)

	protected := r.Group("/")
	protected.Use(middleware.AuthMiddleware(registry))
	meHandler := handlers.NewMeHandler(nil, nil)
	protected.GET("/me", meHandler.Get)

	return r
}

// ── Tests ─────────────────────────────────────────────────────────────────────

// TestBearerPrefix_HS256JWT_RoutesToJWTProvider verifies that an HS256 JWT
// issued by the identify service is handled by the JWT provider, not skipped
// to the OIDC provider.
func TestBearerPrefix_HS256JWT_RoutesToJWTProvider(t *testing.T) {
	db := testDB(t)
	idp := newFakeOIDCServerForIntegration(t)
	engine := buildServerWithOIDC(t, db, idp.url, "test-client")

	_, signed := seedJWTCredential(t, db, "alice", testJWTSecret)

	w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + signed})
	if w.Code != http.StatusOK {
		t.Errorf("HS256 JWT: got %d, want 200\nbody: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	decodeJSON(t, w, &resp)
	if resp["primary_identifier"] != "alice" {
		t.Errorf("primary_identifier: got %v, want alice", resp["primary_identifier"])
	}
}

// TestBearerPrefix_RS256OIDCToken_FallsThroughToOIDCProvider verifies that
// an RS256 OIDC token causes JWT provider to ErrSkip and OIDC to handle it.
func TestBearerPrefix_RS256OIDCToken_FallsThroughToOIDCProvider(t *testing.T) {
	db := testDB(t)
	idp := newFakeOIDCServerForIntegration(t)
	engine := buildServerWithOIDC(t, db, idp.url, "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"sub":   "oidc-user-sub",
		"aud":   "test-client",
		"email": "oidcuser@example.com",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})

	w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusOK {
		t.Errorf("RS256 OIDC token: got %d, want 200\nbody: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	decodeJSON(t, w, &resp)
	if resp["primary_identifier"] != "oidcuser@example.com" {
		t.Errorf("primary_identifier: got %v, want oidcuser@example.com", resp["primary_identifier"])
	}
}

// TestBearerPrefix_WrongIssuerOIDCToken_Returns401 verifies that an RS256
// token with a mismatched issuer causes both providers to skip → 401.
func TestBearerPrefix_WrongIssuerOIDCToken_Returns401(t *testing.T) {
	db := testDB(t)
	idp := newFakeOIDCServerForIntegration(t)
	engine := buildServerWithOIDC(t, db, idp.url, "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"iss": "https://some-other-idp.example.com",
		"sub": "user-123",
		"aud": "test-client",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong issuer: got %d, want 401", w.Code)
	}
}

// TestBearerPrefix_HS256JWT_WhenJWTProviderDisabled verifies that an HS256 JWT
// is rejected when only the OIDC provider is active (OIDC peeks the issuer,
// which won't match → ErrSkip → 401).
func TestBearerPrefix_HS256JWT_WhenJWTProviderDisabled(t *testing.T) {
	db := testDB(t)
	idp := newFakeOIDCServerForIntegration(t)

	cfg := &config.Config{
		EnabledProviders:     "test-oidc",
		JWTSecret:            testJWTSecret,
		TokenLifetimeSeconds: 3600,
	}
	ctx := context.Background()
	registry := auth.NewRegistry(cfg.EnabledProviders)

	oidcP := oidcprovider.NewOIDCProvider(db, "test-oidc", idp.url, "test-client")
	if err := registry.Register(ctx, oidcP); err != nil {
		t.Fatalf("register test-oidc: %v", err)
	}

	r := gin.New()
	protected := r.Group("/")
	protected.Use(middleware.AuthMiddleware(registry))
	meHandler := handlers.NewMeHandler(nil, nil)
	protected.GET("/me", meHandler.Get)

	seedIdentity(t, db, "alice")
	signed := makeTestJWT(t, testJWTSecret, map[string]any{"sub": "alice"})

	w := get(r, "/me", map[string]string{"Authorization": "Bearer " + signed})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("HS256 JWT without JWT provider: got %d, want 401", w.Code)
	}
}
