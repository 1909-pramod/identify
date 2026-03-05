package oidc

import (
	"fmt"

	"gorm.io/gorm"
)

// NewAzureProvider returns an OIDCProvider pre-configured for Azure Active Directory.
//
// tenantID is the Azure AD tenant (e.g. "contoso.onmicrosoft.com" or the GUID).
// clientID is the Application (client) ID registered in Azure AD.
//
// The provider self-disables when either value is empty.
func NewAzureProvider(db *gorm.DB, clientID, tenantID string) *OIDCProvider {
	issuer := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenantID)
	return NewOIDCProvider(db, "azure", issuer, clientID)
}
