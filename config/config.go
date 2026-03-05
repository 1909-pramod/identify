package config

import (
	"os"
	"strconv"
	"strings"
)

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

	// AzureClientID is the Application (client) ID registered in Azure Active Directory.
	// Required by the "azure" provider; self-disables when empty.
	AzureClientID string

	// AzureTenantID is the Azure AD tenant (domain or GUID).
	// Required by the "azure" provider; self-disables when empty.
	AzureTenantID string

	// OktaClientID is the Okta application client ID.
	// Required by the "okta" provider; self-disables when empty.
	OktaClientID string

	// OktaDomain is the Okta organisation domain, e.g. "dev-12345.okta.com".
	// Required by the "okta" provider; self-disables when empty.
	OktaDomain string

	// TokenLifetimeSeconds is how long issued JWTs remain valid.
	// Reads TOKEN_LIFETIME_SECONDS; defaults to 3600 (1 hour).
	TokenLifetimeSeconds int

	// Port is the TCP port the HTTP server listens on. Defaults to "8080".
	Port string

	// DBDriver selects the database backend: "sqlite" (default) or "postgres".
	DBDriver string

	// DatabaseURL is the DSN passed to the selected driver.
	// SQLite:   path to the database file, e.g. "app.db" (default).
	// Postgres: standard DSN, e.g. "host=localhost user=identify password=secret dbname=identify port=5432 sslmode=disable".
	DatabaseURL string

	// RBACEnabled controls whether the Casbin AuthzMiddleware is active.
	// Reads RBAC_ENABLED; defaults to false.
	RBACEnabled bool

	// RBACSuperAdmins is the set of PrimaryIdentifiers that bypass RBAC checks.
	// Reads RBAC_SUPERADMIN as a comma-separated list, e.g. "alice,bob".
	RBACSuperAdmins map[string]bool

	// RBACMatchMode selects the resource matching strategy for RBAC policies.
	// Reads RBAC_MATCH_MODE; valid values: "exact" (default), "glob", "hierarchy".
	RBACMatchMode string
}

// C is the package-level config loaded at startup.
var C = Load()

// parseSuperAdmins splits a comma-separated list of identifiers into a set.
func parseSuperAdmins(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	set := make(map[string]bool)
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	return set
}

// Load reads all configuration from environment variables.
func Load() *Config {
	lifetime := 3600
	if v := os.Getenv("TOKEN_LIFETIME_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			lifetime = n
		}
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	driver := os.Getenv("DB_DRIVER")
	if driver == "" {
		driver = "sqlite"
	}
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" && driver == "sqlite" {
		dbURL = "app.db"
	}

	return &Config{
		EnabledProviders:     os.Getenv("ENABLED_PROVIDERS"),
		JWTSecret:            os.Getenv("JWT_SECRET"),
		GoogleClientID:       os.Getenv("GOOGLE_CLIENT_ID"),
		AzureClientID:        os.Getenv("AZURE_CLIENT_ID"),
		AzureTenantID:        os.Getenv("AZURE_TENANT_ID"),
		OktaClientID:         os.Getenv("OKTA_CLIENT_ID"),
		OktaDomain:           os.Getenv("OKTA_DOMAIN"),
		TokenLifetimeSeconds: lifetime,
		Port:                 port,
		DBDriver:             driver,
		DatabaseURL:          dbURL,
		RBACEnabled:          os.Getenv("RBAC_ENABLED") == "true",
		RBACSuperAdmins:      parseSuperAdmins(os.Getenv("RBAC_SUPERADMIN")),
		RBACMatchMode:        os.Getenv("RBAC_MATCH_MODE"),
	}
}
