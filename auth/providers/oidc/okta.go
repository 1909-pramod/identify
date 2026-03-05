package oidc

import (
	"fmt"

	"gorm.io/gorm"
)

// NewOktaProvider returns an OIDCProvider pre-configured for Okta.
//
// domain is your Okta organisation domain, e.g. "dev-12345.okta.com".
// clientID is the Okta application client ID.
//
// The provider self-disables when either value is empty.
// If you use a custom authorisation server, pass its full issuer URL as domain
// (e.g. "dev-12345.okta.com/oauth2/default") — the "https://" prefix is added automatically.
func NewOktaProvider(db *gorm.DB, clientID, domain string) *OIDCProvider {
	issuer := fmt.Sprintf("https://%s", domain)
	return NewOIDCProvider(db, "okta", issuer, clientID)
}
