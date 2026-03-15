package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"identify/auth"
	"identify/models"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testSecret = "test-jwt-secret-32-chars-padding!"

func makeHS256Token(t *testing.T, secret string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func makeRS256Token(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub": "rsauser",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign RS256 token: %v", err)
	}
	return signed
}

func TestJWTProvider_Metadata(t *testing.T) {
	p := NewJWTProvider(nil, "")
	if p.Name() != "jwt" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "Bearer " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
}

func TestJWTProvider_Init_NoSecret(t *testing.T) {
	p := NewJWTProvider(nil, "")
	if err := p.Init(context.Background()); !errors.Is(err, auth.ErrDisabled) {
		t.Errorf("empty secret: want ErrDisabled, got %v", err)
	}
}

func TestJWTProvider_Init_WithSecret(t *testing.T) {
	p := NewJWTProvider(nil, testSecret)
	if err := p.Init(context.Background()); err != nil {
		t.Errorf("valid secret: unexpected error %v", err)
	}
}

func TestJWTProvider_Resolve_ValidWithJTI(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")

	expiry := time.Now().Add(time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialJWT,
		Value:      "test-jti-123",
		IdentityID: id.ID,
		ExpiryAt:   &expiry,
	})

	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "alice",
		"jti": "test-jti-123",
		"iss": "identify",
		"exp": expiry.Unix(),
	})

	got, err := p.Resolve(context.Background(), signed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "alice" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}
}

func TestJWTProvider_Resolve_ValidBySub(t *testing.T) {
	db := testDB(t)
	seedIdentity(t, db, "alice")

	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	// No jti claim — falls back to sub lookup.
	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	got, err := p.Resolve(context.Background(), signed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "alice" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}
}

func TestJWTProvider_Resolve_ExpiredToken(t *testing.T) {
	db := testDB(t)
	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(-time.Hour).Unix(),
	})

	if _, err := p.Resolve(context.Background(), signed); err == nil {
		t.Error("expected error for expired token")
	}
}

func TestJWTProvider_Resolve_WrongSecret(t *testing.T) {
	db := testDB(t)
	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeHS256Token(t, "different-secret", jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	if _, err := p.Resolve(context.Background(), signed); err == nil {
		t.Error("expected error for wrong secret")
	}
}

func TestJWTProvider_Resolve_RS256_ErrSkip(t *testing.T) {
	db := testDB(t)
	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeRS256Token(t)
	_, err := p.Resolve(context.Background(), signed)
	if !errors.Is(err, auth.ErrSkip) {
		t.Errorf("RS256 token: want ErrSkip, got %v", err)
	}
}

func TestJWTProvider_Resolve_JTINotInDB(t *testing.T) {
	db := testDB(t)
	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "alice",
		"jti": "nonexistent-jti",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	if _, err := p.Resolve(context.Background(), signed); err == nil {
		t.Error("expected error for JTI not found in DB (revoked/never issued)")
	}
}

func TestJWTProvider_Resolve_JTIExpiredInDB(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	past := time.Now().Add(-time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialJWT,
		Value:      "expired-jti",
		IdentityID: id.ID,
		ExpiryAt:   &past,
	})

	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	// Token itself is not expired — the DB row is.
	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "alice",
		"jti": "expired-jti",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	if _, err := p.Resolve(context.Background(), signed); err == nil {
		t.Error("expected error for DB-expired JTI")
	}
}

func TestJWTProvider_Resolve_SubjectNotFound(t *testing.T) {
	db := testDB(t)
	p := NewJWTProvider(db, testSecret)
	_ = p.Init(context.Background())

	signed := makeHS256Token(t, testSecret, jwt.MapClaims{
		"sub": "ghost",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	if _, err := p.Resolve(context.Background(), signed); err == nil {
		t.Error("expected error for unknown subject")
	}
}
