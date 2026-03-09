package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"time"

	crewjamsaml "github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"identify/config"
	"identify/models"
)

// Handler implements SAML Service Provider (SP) endpoints.
//
// Three routes are registered as public (no AuthMiddleware):
//
//	GET  /saml/metadata  – SP XML metadata for IdP configuration
//	GET  /saml/login     – redirect to IdP with AuthnRequest
//	POST /saml/acs       – Assertion Consumer Service; issues internal JWT
type Handler struct {
	sp  crewjamsaml.ServiceProvider
	db  *gorm.DB
	cfg *config.Config
}

// New creates a Handler by fetching the IdP metadata and setting up the SP.
// Returns an error when any required config field is missing or the IdP
// metadata URL is unreachable.
func New(db *gorm.DB, cfg *config.Config) (*Handler, error) {
	if cfg.SAMLIDPMetadataURL == "" {
		return nil, errors.New("SAML_IDP_METADATA_URL is required")
	}
	if cfg.SAMLEntityID == "" {
		return nil, errors.New("SAML_SP_ENTITY_ID is required")
	}
	if cfg.SAMLSPACSURL == "" {
		return nil, errors.New("SAML_SP_ACS_URL is required")
	}

	key, cert, err := loadOrGenerateKeyPair(cfg.SAMLSPKey, cfg.SAMLSPCert)
	if err != nil {
		return nil, fmt.Errorf("saml: key/cert: %w", err)
	}

	metadataURL, err := url.Parse(cfg.SAMLEntityID)
	if err != nil {
		return nil, fmt.Errorf("saml: invalid entity ID URL: %w", err)
	}
	acsURL, err := url.Parse(cfg.SAMLSPACSURL)
	if err != nil {
		return nil, fmt.Errorf("saml: invalid ACS URL: %w", err)
	}

	idpMetadata, err := fetchIDPMetadata(cfg.SAMLIDPMetadataURL)
	if err != nil {
		return nil, fmt.Errorf("saml: fetch IdP metadata: %w", err)
	}

	sp := crewjamsaml.ServiceProvider{
		Key:         key,
		Certificate: cert,
		MetadataURL: *metadataURL,
		AcsURL:      *acsURL,
		IDPMetadata: idpMetadata,
	}

	return &Handler{sp: sp, db: db, cfg: cfg}, nil
}

// Metadata handles GET /saml/metadata.
// Returns the SP metadata XML that IdP administrators import to configure the trust.
func (h *Handler) Metadata(c *gin.Context) {
	md := h.sp.Metadata()
	xmlBytes, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	c.Data(http.StatusOK, "application/xml; charset=utf-8", xmlBytes)
}

// InitiateLogin handles GET /saml/login.
// Builds an AuthnRequest and redirects the browser to the IdP SSO URL.
//
// Optional query param:
//
//	redirect_uri – where to send the user after successful login (with ?token=…).
//	              Falls back to SAML_REDIRECT_URL from config.
func (h *Handler) InitiateLogin(c *gin.Context) {
	redirectURI := c.Query("redirect_uri")
	if redirectURI == "" {
		redirectURI = h.cfg.SAMLRedirectURL
	}
	// relay state carries the redirect URI through the IdP round-trip.
	authURL, err := h.sp.MakeRedirectAuthenticationRequest(redirectURI)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to build SAML request"})
		return
	}
	c.Redirect(http.StatusFound, authURL.String())
}

// ACS handles POST /saml/acs (Assertion Consumer Service).
// The IdP posts the SAMLResponse here. On success the handler:
//  1. Validates the assertion with crewjam/saml.
//  2. Finds or creates an Identity + ProviderLink keyed on NameID.
//  3. Issues an HMAC-SHA256 JWT (same as POST /auth).
//  4. Redirects to the relay state URL with ?token=<jwt>, or returns JSON.
func (h *Handler) ACS(c *gin.Context) {
	// possibleRequestIDs is empty because we don't persist SP-side request IDs.
	// crewjam/saml still enforces NotOnOrAfter and OneTimeUse conditions.
	assertion, err := h.sp.ParseResponse(c.Request, []string{})
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid SAML response"})
		return
	}

	if assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Value == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "SAML assertion missing NameID"})
		return
	}
	nameID := assertion.Subject.NameID.Value

	// Extract email from common attribute names/OIDs.
	email := extractAttribute(assertion,
		"email",
		"mail",
		"urn:oid:0.9.2342.19200300.100.1.3",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		"http://schemas.xmlsoap.org/claims/EmailAddress",
	)

	identity, err := h.findOrCreateIdentity(nameID, email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve identity"})
		return
	}

	// Issue internal JWT — identical to TokenHandler.Issue.
	jti := uuid.NewString()
	now := time.Now()
	expiry := now.Add(time.Duration(h.cfg.TokenLifetimeSeconds) * time.Second)

	claims := jwt.MapClaims{
		"sub": identity.PrimaryIdentifier,
		"jti": jti,
		"iss": "identify",
		"iat": now.Unix(),
		"exp": expiry.Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(h.cfg.JWTSecret))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to sign token"})
		return
	}

	cred := models.Credential{
		Type:       models.CredentialJWT,
		Value:      jti,
		IdentityID: identity.ID,
		ExpiryAt:   &expiry,
	}
	if err := h.db.Create(&cred).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store token"})
		return
	}

	// Redirect to relay state URL with token, or fall back to JSON.
	if relayState := c.PostForm("RelayState"); relayState != "" {
		if dest, err := url.Parse(relayState); err == nil {
			q := dest.Query()
			q.Set("token", signed)
			dest.RawQuery = q.Encode()
			c.Redirect(http.StatusFound, dest.String())
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"token":      signed,
		"token_type": "Bearer",
		"expires_in": h.cfg.TokenLifetimeSeconds,
	})
}

// findOrCreateIdentity looks up the ProviderLink for the given NameID.
// On first login it creates both the Identity and the link.
func (h *Handler) findOrCreateIdentity(nameID, email string) (*models.Identity, error) {
	var link models.ProviderLink
	err := h.db.Preload("Identity").
		Where("provider = ? AND external_id = ?", "saml", nameID).
		First(&link).Error
	if err == nil {
		if link.Identity.ExpiryAt != nil && link.Identity.ExpiryAt.Before(time.Now()) {
			return nil, errors.New("identity expired")
		}
		return &link.Identity, nil
	}

	primaryID := email
	if primaryID == "" {
		primaryID = nameID
	}

	identity := models.Identity{
		PrimaryIdentifier:   primaryID,
		IdentifierGroupType: "saml",
		IdentifierGroupName: "saml",
	}
	if err := h.db.Create(&identity).Error; err != nil {
		return nil, errors.New("saml: failed to create identity")
	}

	link = models.ProviderLink{
		Provider:   "saml",
		ExternalID: nameID,
		Email:      email,
		IdentityID: identity.ID,
	}
	if err := h.db.Create(&link).Error; err != nil {
		return nil, errors.New("saml: failed to create provider link")
	}

	return &identity, nil
}

// extractAttribute returns the first value of the first matching attribute
// in the assertion (matched by Name or FriendlyName).
func extractAttribute(assertion *crewjamsaml.Assertion, names ...string) string {
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}
	for _, stmt := range assertion.AttributeStatements {
		for _, attr := range stmt.Attributes {
			if nameSet[attr.Name] || nameSet[attr.FriendlyName] {
				if len(attr.Values) > 0 {
					return attr.Values[0].Value
				}
			}
		}
	}
	return ""
}

// fetchIDPMetadata fetches and parses the IdP metadata XML from the given URL.
func fetchIDPMetadata(metadataURL string) (*crewjamsaml.EntityDescriptor, error) {
	parsed, err := url.Parse(metadataURL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return samlsp.FetchMetadata(ctx, http.DefaultClient, *parsed)
}

// loadOrGenerateKeyPair parses PEM-encoded key and cert when both are provided,
// or generates an ephemeral self-signed RSA-2048 pair otherwise.
func loadOrGenerateKeyPair(keyPEM, certPEM string) (*rsa.PrivateKey, *x509.Certificate, error) {
	if keyPEM != "" && certPEM != "" {
		keyBlock, _ := pem.Decode([]byte(keyPEM))
		if keyBlock == nil {
			return nil, nil, errors.New("invalid PEM key block")
		}
		key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certBlock, _ := pem.Decode([]byte(certPEM))
		if certBlock == nil {
			return nil, nil, errors.New("invalid PEM certificate block")
		}
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return nil, nil, err
		}
		return key, cert, nil
	}

	// Auto-generate an ephemeral key pair. The SP metadata is regenerated on
	// every restart, so the IdP will need to be reconfigured. For production,
	// provide SAML_SP_KEY and SAML_SP_CERT.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "identify-saml-sp"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}
