package oidc

import (
	"context"
	"identify/auth"
	"identify/models"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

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

// TestPeekIssuer_Valid verifies iss extraction from a JWT without signature verification.
// Payload base64url decodes to {"iss":"https://accounts.google.com","sub":"123"}.
func TestPeekIssuer_Valid(t *testing.T) {
	header := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
	payload := "eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLCJzdWIiOiIxMjMifQ"
	sig := "c2lnbmF0dXJl"
	token := header + "." + payload + "." + sig

	iss, err := peekIssuer(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if iss != "https://accounts.google.com" {
		t.Errorf("got %q, want %q", iss, "https://accounts.google.com")
	}
}

func TestPeekIssuer_NotJWT(t *testing.T) {
	if _, err := peekIssuer("notajwt"); err == nil {
		t.Error("expected error for non-JWT string")
	}
	if _, err := peekIssuer("only.two"); err == nil {
		t.Error("expected error for two-part string")
	}
}

func TestPeekIssuer_InvalidBase64(t *testing.T) {
	if _, err := peekIssuer("header.!!!invalid!!!.sig"); err == nil {
		t.Error("expected error for invalid base64 payload")
	}
}

func TestOIDCProvider_FindOrCreateIdentity_New(t *testing.T) {
	db := testDB(t)
	p := NewOIDCProvider(db, "google", "https://accounts.google.com", "client-id")

	identity, err := p.findOrCreateIdentity("google-sub-123", "user@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if identity.PrimaryIdentifier != "user@example.com" {
		t.Errorf("PrimaryIdentifier: got %q", identity.PrimaryIdentifier)
	}
	if identity.IdentifierGroupName != "google" {
		t.Errorf("IdentifierGroupName: got %q", identity.IdentifierGroupName)
	}

	var link models.ProviderLink
	if err := db.Where("provider = ? AND external_id = ?", "google", "google-sub-123").First(&link).Error; err != nil {
		t.Errorf("ProviderLink not created: %v", err)
	}
}

func TestOIDCProvider_FindOrCreateIdentity_Existing(t *testing.T) {
	db := testDB(t)
	p := NewOIDCProvider(db, "google", "https://accounts.google.com", "client-id")

	first, err := p.findOrCreateIdentity("google-sub-456", "user@example.com")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	second, err := p.findOrCreateIdentity("google-sub-456", "user@example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if first.ID != second.ID {
		t.Errorf("second call returned different identity: got ID %d, want %d", second.ID, first.ID)
	}

	var count int64
	db.Model(&models.ProviderLink{}).Where("provider = ? AND external_id = ?", "google", "google-sub-456").Count(&count)
	if count != 1 {
		t.Errorf("expected 1 ProviderLink, got %d", count)
	}
}

func TestNewGoogleProvider(t *testing.T) {
	p := NewGoogleProvider(nil, "my-client-id")
	if p.Name() != "google" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.issuer != googleIssuer {
		t.Errorf("issuer: got %q, want %q", p.issuer, googleIssuer)
	}
	if p.clientID != "my-client-id" {
		t.Errorf("clientID: got %q", p.clientID)
	}
}

func TestNewAzureProvider(t *testing.T) {
	p := NewAzureProvider(nil, "client-id", "mytenant.onmicrosoft.com")
	if p.Name() != "azure" {
		t.Errorf("Name: got %q", p.Name())
	}
	want := "https://login.microsoftonline.com/mytenant.onmicrosoft.com/v2.0"
	if p.issuer != want {
		t.Errorf("issuer: got %q, want %q", p.issuer, want)
	}
}

func TestNewOktaProvider(t *testing.T) {
	p := NewOktaProvider(nil, "client-id", "dev-12345.okta.com")
	if p.Name() != "okta" {
		t.Errorf("Name: got %q", p.Name())
	}
	want := "https://dev-12345.okta.com"
	if p.issuer != want {
		t.Errorf("issuer: got %q, want %q", p.issuer, want)
	}
}

func TestOIDCProvider_Init_NoClientID(t *testing.T) {
	p := NewOIDCProvider(nil, "google", "https://accounts.google.com", "")
	err := p.Init(context.Background())
	if err != auth.ErrDisabled {
		t.Errorf("empty clientID: want ErrDisabled, got %v", err)
	}
}

func TestOIDCProvider_Metadata(t *testing.T) {
	p := NewOIDCProvider(nil, "myidp", "https://idp.example.com", "cid")
	if p.Name() != "myidp" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "Bearer " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
}
