package providers

import (
	"context"
	"identify/models"
	"testing"
	"time"
)

func TestAPIKeyProvider_Metadata(t *testing.T) {
	p := NewAPIKeyProvider(nil)
	if p.Name() != "apikey" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "X-Api-Key " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
	if err := p.Init(context.Background()); err != nil {
		t.Errorf("Init: got %v", err)
	}
}

func TestAPIKeyProvider_Resolve_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "svc-account")

	db.Create(&models.Credential{
		Type:       models.CredentialAPIKey,
		Value:      "key-abc123",
		IdentityID: id.ID,
	})

	p := NewAPIKeyProvider(db)
	got, err := p.Resolve(context.Background(), "key-abc123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "svc-account" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}
}

func TestAPIKeyProvider_Resolve_NotFound(t *testing.T) {
	db := testDB(t)
	p := NewAPIKeyProvider(db)
	if _, err := p.Resolve(context.Background(), "no-such-key"); err == nil {
		t.Error("expected error for missing API key")
	}
}

func TestAPIKeyProvider_Resolve_Expired(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "svc")

	past := time.Now().Add(-time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialAPIKey,
		Value:      "old-key",
		IdentityID: id.ID,
		ExpiryAt:   &past,
	})

	p := NewAPIKeyProvider(db)
	if _, err := p.Resolve(context.Background(), "old-key"); err == nil {
		t.Error("expected error for expired API key")
	}
}

func TestAPIKeyProvider_Resolve_IdentityExpired(t *testing.T) {
	db := testDB(t)
	past := time.Now().Add(-time.Hour)
	id := models.Identity{PrimaryIdentifier: "svc", ExpiryAt: &past}
	db.Create(&id)

	db.Create(&models.Credential{
		Type:       models.CredentialAPIKey,
		Value:      "valid-key",
		IdentityID: id.ID,
	})

	p := NewAPIKeyProvider(db)
	if _, err := p.Resolve(context.Background(), "valid-key"); err == nil {
		t.Error("expected error for expired identity")
	}
}
