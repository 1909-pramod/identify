package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testFakeKeyID = "test-key-1"

// fakeOIDCServer is an in-process OIDC identity provider for use in tests.
// It serves a discovery document and JWKS endpoint, and signs RS256 tokens
// with its own key. Each call to newFakeOIDCServer gets a fresh key and a
// unique httptest.Server URL, so tests that run in parallel never collide.
type fakeOIDCServer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newFakeOIDCServer(t *testing.T) *fakeOIDCServer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	f := &fakeOIDCServer{key: key}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.serveDiscovery)
	mux.HandleFunc("/keys", f.serveJWKS)
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Server.Close)
	return f
}

// serveDiscovery returns the minimal OIDC discovery document that go-oidc
// requires: issuer (must match the URL passed to NewProvider) and jwks_uri.
func (f *fakeOIDCServer) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"issuer":                                f.URL,
		"jwks_uri":                              f.URL + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// serveJWKS returns the server's public key as a JSON Web Key Set.
// The key is encoded manually — no extra dependency needed.
func (f *fakeOIDCServer) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := &f.key.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())

	keyset := map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"kid": testFakeKeyID,
				"alg": "RS256",
				"use": "sig",
				"n":   n,
				"e":   e,
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(keyset)
}

// signToken signs an RS256 JWT with the fake IdP's private key.
// The iss claim defaults to the server URL unless explicitly set in claims.
// The exp claim defaults to one hour from now unless explicitly set.
func (f *fakeOIDCServer) signToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = f.URL
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = time.Now().Unix()
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = testFakeKeyID
	signed, err := tok.SignedString(f.key)
	if err != nil {
		t.Fatalf("sign OIDC token: %v", err)
	}
	return signed
}
