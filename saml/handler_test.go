package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"identify/models"
	"math/big"
	"testing"
	"time"

	crewjamsaml "github.com/crewjam/saml"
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

// generateTestKeyPair creates a self-signed RSA key+cert for tests.
func generateTestKeyPair(t *testing.T) (keyPEM, certPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	keyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
	certPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	}))
	return
}

func TestLoadOrGenerateKeyPair_Generates(t *testing.T) {
	key, cert, err := loadOrGenerateKeyPair("", "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if key == nil {
		t.Error("key should not be nil")
	}
	if cert == nil {
		t.Error("cert should not be nil")
	}
	if cert.Subject.CommonName != "identify-saml-sp" {
		t.Errorf("CN: got %q", cert.Subject.CommonName)
	}
}

func TestLoadOrGenerateKeyPair_LoadsProvided(t *testing.T) {
	keyPEM, certPEM := generateTestKeyPair(t)

	key, cert, err := loadOrGenerateKeyPair(keyPEM, certPEM)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if key == nil || cert == nil {
		t.Error("key and cert should not be nil")
	}
	if cert.Subject.CommonName != "test" {
		t.Errorf("CN: got %q, want test", cert.Subject.CommonName)
	}
}

func TestLoadOrGenerateKeyPair_InvalidKeyPEM(t *testing.T) {
	_, certPEM := generateTestKeyPair(t)
	if _, _, err := loadOrGenerateKeyPair("not-a-pem", certPEM); err == nil {
		t.Error("expected error for invalid key PEM")
	}
}

func TestLoadOrGenerateKeyPair_InvalidCertPEM(t *testing.T) {
	keyPEM, _ := generateTestKeyPair(t)
	if _, _, err := loadOrGenerateKeyPair(keyPEM, "not-a-pem"); err == nil {
		t.Error("expected error for invalid cert PEM")
	}
}

func TestLoadOrGenerateKeyPair_OnlyKeyProvided(t *testing.T) {
	keyPEM, _ := generateTestKeyPair(t)
	// Only key provided (cert empty) → auto-generate.
	key, cert, err := loadOrGenerateKeyPair(keyPEM, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Falls through to generation since certPEM is empty.
	if key == nil || cert == nil {
		t.Error("should have generated a key pair")
	}
}

func TestExtractAttribute_ByName(t *testing.T) {
	assertion := &crewjamsaml.Assertion{
		AttributeStatements: []crewjamsaml.AttributeStatement{
			{
				Attributes: []crewjamsaml.Attribute{
					{
						Name: "email",
						Values: []crewjamsaml.AttributeValue{
							{Value: "user@example.com"},
						},
					},
				},
			},
		},
	}

	got := extractAttribute(assertion, "email")
	if got != "user@example.com" {
		t.Errorf("got %q, want user@example.com", got)
	}
}

func TestExtractAttribute_ByFriendlyName(t *testing.T) {
	assertion := &crewjamsaml.Assertion{
		AttributeStatements: []crewjamsaml.AttributeStatement{
			{
				Attributes: []crewjamsaml.Attribute{
					{
						FriendlyName: "mail",
						Name:         "urn:oid:0.9.2342.19200300.100.1.3",
						Values: []crewjamsaml.AttributeValue{
							{Value: "user@company.com"},
						},
					},
				},
			},
		},
	}

	got := extractAttribute(assertion, "mail")
	if got != "user@company.com" {
		t.Errorf("got %q, want user@company.com", got)
	}
}

func TestExtractAttribute_NotFound(t *testing.T) {
	assertion := &crewjamsaml.Assertion{
		AttributeStatements: []crewjamsaml.AttributeStatement{
			{
				Attributes: []crewjamsaml.Attribute{
					{Name: "other", Values: []crewjamsaml.AttributeValue{{Value: "v"}}},
				},
			},
		},
	}

	got := extractAttribute(assertion, "email", "mail")
	if got != "" {
		t.Errorf("got %q, want empty string", got)
	}
}

func TestExtractAttribute_EmptyValues(t *testing.T) {
	assertion := &crewjamsaml.Assertion{
		AttributeStatements: []crewjamsaml.AttributeStatement{
			{
				Attributes: []crewjamsaml.Attribute{
					{Name: "email", Values: []crewjamsaml.AttributeValue{}},
				},
			},
		},
	}

	got := extractAttribute(assertion, "email")
	if got != "" {
		t.Errorf("got %q, want empty string for no values", got)
	}
}

func TestSAMLHandler_FindOrCreateIdentity_New(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}

	identity, err := h.findOrCreateIdentity("saml-nameid-123", "user@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if identity.PrimaryIdentifier != "user@example.com" {
		t.Errorf("PrimaryIdentifier: got %q", identity.PrimaryIdentifier)
	}
	if identity.IdentifierGroupType != "saml" {
		t.Errorf("IdentifierGroupType: got %q", identity.IdentifierGroupType)
	}

	var link models.ProviderLink
	if err := db.Where("provider = ? AND external_id = ?", "saml", "saml-nameid-123").First(&link).Error; err != nil {
		t.Errorf("ProviderLink not created: %v", err)
	}
}

func TestSAMLHandler_FindOrCreateIdentity_NoEmail(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}

	// With no email, PrimaryIdentifier should fall back to NameID.
	identity, err := h.findOrCreateIdentity("saml-nameid-456", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if identity.PrimaryIdentifier != "saml-nameid-456" {
		t.Errorf("PrimaryIdentifier: got %q, want nameid", identity.PrimaryIdentifier)
	}
}

func TestSAMLHandler_FindOrCreateIdentity_Existing(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}

	first, err := h.findOrCreateIdentity("saml-nameid-789", "user@example.com")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	second, err := h.findOrCreateIdentity("saml-nameid-789", "user@example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if first.ID != second.ID {
		t.Errorf("expected same identity, got IDs %d and %d", first.ID, second.ID)
	}

	var count int64
	db.Model(&models.ProviderLink{}).Where("provider = ? AND external_id = ?", "saml", "saml-nameid-789").Count(&count)
	if count != 1 {
		t.Errorf("expected 1 ProviderLink, got %d", count)
	}
}

func TestSAMLHandler_FindOrCreateIdentity_ExpiredIdentity(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}

	// Pre-seed an expired identity with a link.
	past := time.Now().Add(-time.Hour)
	id := models.Identity{PrimaryIdentifier: "user@example.com", ExpiryAt: &past}
	db.Create(&id)
	db.Create(&models.ProviderLink{Provider: "saml", ExternalID: "expired-nameid", IdentityID: id.ID})

	_, err := h.findOrCreateIdentity("expired-nameid", "user@example.com")
	if err == nil {
		t.Error("expected error for expired identity")
	}
}
