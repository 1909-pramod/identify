package config

import "os"

// Config holds all server configuration loaded from environment variables.
// This is the single place where os.Getenv is called — add new variables here.
type Config struct {
	// EnabledProviders is a comma-separated list of provider names to activate,
	// e.g. "jwt,basic,google". Controls which auth providers are registered.
	EnabledProviders string

	// JWTSecret is the HMAC-SHA256 signing secret for internally-issued JWTs.
	// Required by the "jwt" provider; that provider self-disables when empty.
	JWTSecret string

	// GoogleClientID is the OAuth2 client ID for Google OIDC token validation.
	// Required by the "google" provider; that provider self-disables when empty.
	GoogleClientID string
}

// C is the package-level config loaded at startup.
var C = Load()

// Load reads all configuration from environment variables.
func Load() *Config {
	return &Config{
		EnabledProviders: os.Getenv("ENABLED_PROVIDERS"),
		JWTSecret:        os.Getenv("JWT_SECRET"),
		GoogleClientID:   os.Getenv("GOOGLE_CLIENT_ID"),
	}
}
