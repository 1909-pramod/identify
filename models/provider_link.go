package models

import "time"

// ProviderLink maps an external provider's user (identified by ExternalID,
// the "sub" claim in OIDC tokens) to an internal Identity.
// One Identity can be linked to multiple external providers.
type ProviderLink struct {
	ID         uint   `gorm:"primaryKey"`
	Provider   string `gorm:"uniqueIndex:idx_provider_external"` // e.g. "google"
	ExternalID string `gorm:"uniqueIndex:idx_provider_external"` // provider's stable sub claim
	Email      string // informational; may change, not used as a key

	IdentityID uint
	Identity   Identity

	CreatedAt time.Time
}
