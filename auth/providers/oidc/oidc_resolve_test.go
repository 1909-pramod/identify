package oidc

import (
	"context"
	"errors"
	"identify/auth"
	"identify/models"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// initProvider creates an OIDCProvider pointing at the given fake IdP and
// calls Init so it fetches the discovery document and sets up the verifier.
func initProvider(t *testing.T, idp *fakeOIDCServer, name, clientID string) *OIDCProvider {
	t.Helper()
	db := testDB(t)
	p := NewOIDCProvider(db, name, idp.URL, clientID)
	if err := p.Init(context.Background()); err != nil {
		t.Fatalf("OIDCProvider.Init: %v", err)
	}
	return p
}

// TestOIDCProvider_Resolve_ValidToken is the happy path: a correctly signed
// RS256 token from the IdP creates an Identity and ProviderLink on first login.
func TestOIDCProvider_Resolve_ValidToken(t *testing.T) {
	idp := newFakeOIDCServer(t)
	db := testDB(t)

	p := NewOIDCProvider(db, "test-idp", idp.URL, "test-client")
	if err := p.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}

	token := idp.signToken(t, jwt.MapClaims{
		"sub":   "user-sub-123",
		"aud":   "test-client",
		"email": "user@example.com",
	})

	identity, err := p.Resolve(context.Background(), token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if identity.PrimaryIdentifier != "user@example.com" {
		t.Errorf("PrimaryIdentifier: got %q, want user@example.com", identity.PrimaryIdentifier)
	}
	if identity.IdentifierGroupName != "test-idp" {
		t.Errorf("IdentifierGroupName: got %q, want test-idp", identity.IdentifierGroupName)
	}
	if identity.IdentifierGroupType != "oidc" {
		t.Errorf("IdentifierGroupType: got %q, want oidc", identity.IdentifierGroupType)
	}

	// Verify the ProviderLink is keyed on sub, not email.
	var link models.ProviderLink
	if err := db.Where("provider = ? AND external_id = ?", "test-idp", "user-sub-123").First(&link).Error; err != nil {
		t.Errorf("ProviderLink not created: %v", err)
	}
}

// TestOIDCProvider_Resolve_ReturningUser verifies idempotency: a second login
// with the same sub returns the same Identity and does not create extra rows.
func TestOIDCProvider_Resolve_ReturningUser(t *testing.T) {
	idp := newFakeOIDCServer(t)
	db := testDB(t)

	p := NewOIDCProvider(db, "test-idp", idp.URL, "test-client")
	if err := p.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}

	makeToken := func() string {
		return idp.signToken(t, jwt.MapClaims{
			"sub":   "returning-sub",
			"aud":   "test-client",
			"email": "user@example.com",
		})
	}

	first, err := p.Resolve(context.Background(), makeToken())
	if err != nil {
		t.Fatalf("first login: %v", err)
	}
	second, err := p.Resolve(context.Background(), makeToken())
	if err != nil {
		t.Fatalf("second login: %v", err)
	}

	if first.ID != second.ID {
		t.Errorf("second login returned a different identity: got ID %d, want %d", second.ID, first.ID)
	}

	var count int64
	db.Model(&models.ProviderLink{}).Where("external_id = ?", "returning-sub").Count(&count)
	if count != 1 {
		t.Errorf("expected 1 ProviderLink after two logins, got %d", count)
	}
}

// TestOIDCProvider_Resolve_WrongIssuer verifies that a token whose iss claim
// does not match the provider's issuer returns ErrSkip (not an error), allowing
// the registry to fall through to the next provider.
func TestOIDCProvider_Resolve_WrongIssuer(t *testing.T) {
	idp := newFakeOIDCServer(t)
	p := initProvider(t, idp, "test-idp", "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"iss": "https://other-issuer.example.com",
		"sub": "user-123",
		"aud": "test-client",
	})

	_, err := p.Resolve(context.Background(), token)
	if !errors.Is(err, auth.ErrSkip) {
		t.Errorf("wrong issuer: want ErrSkip, got %v", err)
	}
}

// TestOIDCProvider_Resolve_ExpiredToken verifies that an expired token is
// rejected with an error (not silently passed through).
func TestOIDCProvider_Resolve_ExpiredToken(t *testing.T) {
	idp := newFakeOIDCServer(t)
	p := initProvider(t, idp, "test-idp", "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"sub": "user-123",
		"aud": "test-client",
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
		"exp": time.Now().Add(-time.Hour).Unix(), // in the past
	})

	if _, err := p.Resolve(context.Background(), token); err == nil {
		t.Error("expected error for expired token, got nil")
	}
}

// TestOIDCProvider_Resolve_WrongAudience verifies that a token whose aud
// does not match the configured clientID is rejected.
func TestOIDCProvider_Resolve_WrongAudience(t *testing.T) {
	idp := newFakeOIDCServer(t)
	p := initProvider(t, idp, "test-idp", "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"sub": "user-123",
		"aud": "wrong-client-id",
	})

	if _, err := p.Resolve(context.Background(), token); err == nil {
		t.Error("expected error for wrong audience, got nil")
	}
}

// TestOIDCProvider_Resolve_ExpiredIdentity verifies that a valid token is still
// rejected when the resolved Identity has passed its ExpiryAt.
func TestOIDCProvider_Resolve_ExpiredIdentity(t *testing.T) {
	idp := newFakeOIDCServer(t)
	db := testDB(t)

	p := NewOIDCProvider(db, "test-idp", idp.URL, "test-client")
	if err := p.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// First login creates the identity.
	token := idp.signToken(t, jwt.MapClaims{
		"sub":   "expiry-test-sub",
		"aud":   "test-client",
		"email": "expiry@example.com",
	})
	if _, err := p.Resolve(context.Background(), token); err != nil {
		t.Fatalf("first login: %v", err)
	}

	// Expire the identity directly in the DB to simulate an admin action.
	past := time.Now().Add(-time.Hour)
	db.Model(&models.Identity{}).
		Where("primary_identifier = ?", "expiry@example.com").
		Update("expiry_at", &past)

	token2 := idp.signToken(t, jwt.MapClaims{
		"sub":   "expiry-test-sub",
		"aud":   "test-client",
		"email": "expiry@example.com",
	})
	if _, err := p.Resolve(context.Background(), token2); err == nil {
		t.Error("expected error for expired identity, got nil")
	}
}

// TestOIDCProvider_Resolve_NoSubClaim verifies that a token missing the sub
// claim is rejected even if the signature is valid.
func TestOIDCProvider_Resolve_NoSubClaim(t *testing.T) {
	idp := newFakeOIDCServer(t)
	p := initProvider(t, idp, "test-idp", "test-client")

	token := idp.signToken(t, jwt.MapClaims{
		"aud":   "test-client",
		"email": "nosub@example.com",
		// no "sub" claim
	})

	if _, err := p.Resolve(context.Background(), token); err == nil {
		t.Error("expected error for missing sub claim, got nil")
	}
}
