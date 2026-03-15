package providers

import (
	"context"
	"identify/models"
	"testing"
	"time"
)

func TestSessionProvider_Metadata(t *testing.T) {
	p := NewSessionProvider(nil)
	if p.Name() != "session" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "Session " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
	if err := p.Init(context.Background()); err != nil {
		t.Errorf("Init: got %v", err)
	}
}

func TestSessionProvider_Resolve_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "bob")

	expiry := time.Now().Add(time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialSession,
		Value:      "sess-token-xyz",
		IdentityID: id.ID,
		ExpiryAt:   &expiry,
	})

	p := NewSessionProvider(db)
	got, err := p.Resolve(context.Background(), "sess-token-xyz")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "bob" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}
}

func TestSessionProvider_Resolve_NotFound(t *testing.T) {
	db := testDB(t)
	p := NewSessionProvider(db)
	if _, err := p.Resolve(context.Background(), "no-such-session"); err == nil {
		t.Error("expected error for missing session")
	}
}

func TestSessionProvider_Resolve_Expired(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "bob")

	past := time.Now().Add(-time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialSession,
		Value:      "old-sess",
		IdentityID: id.ID,
		ExpiryAt:   &past,
	})

	p := NewSessionProvider(db)
	if _, err := p.Resolve(context.Background(), "old-sess"); err == nil {
		t.Error("expected error for expired session")
	}
}

func TestSessionProvider_Resolve_IdentityExpired(t *testing.T) {
	db := testDB(t)
	past := time.Now().Add(-time.Hour)
	id := models.Identity{PrimaryIdentifier: "bob", ExpiryAt: &past}
	db.Create(&id)

	expiry := time.Now().Add(time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialSession,
		Value:      "valid-sess",
		IdentityID: id.ID,
		ExpiryAt:   &expiry,
	})

	p := NewSessionProvider(db)
	if _, err := p.Resolve(context.Background(), "valid-sess"); err == nil {
		t.Error("expected error for expired identity")
	}
}
