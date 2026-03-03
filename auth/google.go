package auth

import (
	"gorm.io/gorm"
)

const googleIssuer = "https://accounts.google.com"

// NewGoogleProvider returns an OIDCProvider pre-configured for Google.
// clientID must match the audience in the Google ID tokens you expect to receive.
// Pass os.Getenv("GOOGLE_CLIENT_ID") — if the env var is unset the provider
// will return ErrDisabled from Init and be silently skipped.
func NewGoogleProvider(db *gorm.DB, clientID string) *OIDCProvider {
	return NewOIDCProvider(db, "google", googleIssuer, clientID)
}
