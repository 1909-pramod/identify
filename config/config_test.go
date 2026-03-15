package config

import (
	"os"
	"testing"
)

func TestParseSuperAdmins(t *testing.T) {
	cases := []struct {
		raw  string
		want map[string]bool
	}{
		{"", nil},
		{"alice", map[string]bool{"alice": true}},
		{"alice,bob", map[string]bool{"alice": true, "bob": true}},
		{"alice, bob , carol", map[string]bool{"alice": true, "bob": true, "carol": true}},
		{" , ", nil},
	}
	for _, tc := range cases {
		got := parseSuperAdmins(tc.raw)
		if len(got) != len(tc.want) {
			t.Errorf("parseSuperAdmins(%q): got len %d, want %d", tc.raw, len(got), len(tc.want))
			continue
		}
		for k := range tc.want {
			if !got[k] {
				t.Errorf("parseSuperAdmins(%q): missing key %q", tc.raw, k)
			}
		}
	}
}

func TestLoad_Defaults(t *testing.T) {
	os.Unsetenv("PORT")
	os.Unsetenv("TOKEN_LIFETIME_SECONDS")
	os.Unsetenv("DB_DRIVER")
	os.Unsetenv("DATABASE_URL")

	cfg := Load()

	if cfg.Port != "8080" {
		t.Errorf("default Port: got %q, want %q", cfg.Port, "8080")
	}
	if cfg.TokenLifetimeSeconds != 3600 {
		t.Errorf("default TokenLifetimeSeconds: got %d, want 3600", cfg.TokenLifetimeSeconds)
	}
	if cfg.DBDriver != "sqlite" {
		t.Errorf("default DBDriver: got %q, want sqlite", cfg.DBDriver)
	}
	if cfg.DatabaseURL != "app.db" {
		t.Errorf("default DatabaseURL: got %q, want app.db", cfg.DatabaseURL)
	}
}

func TestLoad_EnvVars(t *testing.T) {
	t.Setenv("PORT", "9090")
	t.Setenv("TOKEN_LIFETIME_SECONDS", "7200")
	t.Setenv("JWT_SECRET", "my-secret")
	t.Setenv("RBAC_ENABLED", "true")
	t.Setenv("RBAC_SUPERADMIN", "admin1,admin2")
	t.Setenv("RBAC_MATCH_MODE", "glob")
	t.Setenv("ENABLED_PROVIDERS", "jwt,basic")

	cfg := Load()

	if cfg.Port != "9090" {
		t.Errorf("Port: got %q", cfg.Port)
	}
	if cfg.TokenLifetimeSeconds != 7200 {
		t.Errorf("TokenLifetimeSeconds: got %d", cfg.TokenLifetimeSeconds)
	}
	if cfg.JWTSecret != "my-secret" {
		t.Errorf("JWTSecret: got %q", cfg.JWTSecret)
	}
	if !cfg.RBACEnabled {
		t.Error("RBACEnabled: want true")
	}
	if !cfg.RBACSuperAdmins["admin1"] || !cfg.RBACSuperAdmins["admin2"] {
		t.Error("RBACSuperAdmins: missing entries")
	}
	if cfg.RBACMatchMode != "glob" {
		t.Errorf("RBACMatchMode: got %q", cfg.RBACMatchMode)
	}
	if cfg.EnabledProviders != "jwt,basic" {
		t.Errorf("EnabledProviders: got %q", cfg.EnabledProviders)
	}
}

func TestLoad_InvalidTokenLifetime(t *testing.T) {
	t.Setenv("TOKEN_LIFETIME_SECONDS", "not-a-number")
	cfg := Load()
	if cfg.TokenLifetimeSeconds != 3600 {
		t.Errorf("invalid TOKEN_LIFETIME_SECONDS should default to 3600, got %d", cfg.TokenLifetimeSeconds)
	}
}
