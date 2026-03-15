package providers

import (
	"context"
	"encoding/base64"
	"identify/models"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestBasicProvider_Metadata(t *testing.T) {
	p := NewBasicProvider(nil)
	if p.Name() != "basic" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "Basic " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
	if err := p.Init(context.Background()); err != nil {
		t.Errorf("Init: got %v", err)
	}
}

func TestBasicProvider_Resolve_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	db.Create(&models.Credential{
		Type:       models.CredentialBasic,
		Value:      "alice",
		Secret:     string(hash),
		IdentityID: id.ID,
	})

	p := NewBasicProvider(db)
	encoded := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	got, err := p.Resolve(context.Background(), encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "alice" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}
}

func TestBasicProvider_Resolve_WrongPassword(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")

	hash, _ := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.MinCost)
	db.Create(&models.Credential{
		Type:       models.CredentialBasic,
		Value:      "alice",
		Secret:     string(hash),
		IdentityID: id.ID,
	})

	p := NewBasicProvider(db)
	encoded := base64.StdEncoding.EncodeToString([]byte("alice:wrong"))
	if _, err := p.Resolve(context.Background(), encoded); err == nil {
		t.Error("expected error for wrong password")
	}
}

func TestBasicProvider_Resolve_UserNotFound(t *testing.T) {
	db := testDB(t)
	p := NewBasicProvider(db)
	encoded := base64.StdEncoding.EncodeToString([]byte("nobody:pass"))
	if _, err := p.Resolve(context.Background(), encoded); err == nil {
		t.Error("expected error for unknown user")
	}
}

func TestBasicProvider_Resolve_InvalidBase64(t *testing.T) {
	p := NewBasicProvider(nil)
	if _, err := p.Resolve(context.Background(), "not!valid!base64"); err == nil {
		t.Error("expected error for invalid base64")
	}
}

func TestBasicProvider_Resolve_MissingColon(t *testing.T) {
	p := NewBasicProvider(nil)
	encoded := base64.StdEncoding.EncodeToString([]byte("nocolon"))
	if _, err := p.Resolve(context.Background(), encoded); err == nil {
		t.Error("expected error for missing colon")
	}
}

func TestBasicProvider_Resolve_Expired(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	past := time.Now().Add(-time.Hour)
	db.Create(&models.Credential{
		Type:       models.CredentialBasic,
		Value:      "alice",
		Secret:     string(hash),
		IdentityID: id.ID,
		ExpiryAt:   &past,
	})

	p := NewBasicProvider(db)
	encoded := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	if _, err := p.Resolve(context.Background(), encoded); err == nil {
		t.Error("expected error for expired credential")
	}
}
