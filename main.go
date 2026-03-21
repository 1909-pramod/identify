package main

import (
	"context"
	"identify/auth"
	"identify/auth/providers"
	oidcprovider "identify/auth/providers/oidc"
	"identify/config"
	"identify/database"
	"identify/handlers"
	"identify/middleware"
	"identify/models"
	"identify/rbac"
	samlhandler "identify/saml"
	"log"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
)

func main() {
	cfg := config.C

	database.Connect()
	database.DB.AutoMigrate(&models.Identity{}, &models.Credential{}, &models.ProviderLink{})

	ctx := context.Background()
	registry := auth.NewRegistry(cfg.EnabledProviders)

	providerList := []auth.Provider{
		// Internal JWT — registered first so it is tried before OIDC for Bearer tokens.
		providers.NewJWTProvider(database.DB, cfg.JWTSecret),
		// Basic auth.
		providers.NewBasicProvider(database.DB),
		// API key — reads X-Api-Key header (middleware converts to synthetic prefix).
		providers.NewAPIKeyProvider(database.DB),
		// Session — opaque tokens via "Session <token>" Authorization header.
		providers.NewSessionProvider(database.DB),
		// Google OIDC — self-disables when GoogleClientID is empty.
		oidcprovider.NewGoogleProvider(database.DB, cfg.GoogleClientID),
		// Azure AD OIDC — self-disables when AzureClientID or AzureTenantID is empty.
		oidcprovider.NewAzureProvider(database.DB, cfg.AzureClientID, cfg.AzureTenantID),
		// Okta OIDC — self-disables when OktaClientID or OktaDomain is empty.
		oidcprovider.NewOktaProvider(database.DB, cfg.OktaClientID, cfg.OktaDomain),
		// GitHub OAuth — validates opaque GitHub user tokens via the GitHub API.
		// No config required; enable by adding "github" to ENABLED_PROVIDERS.
		// Registered last among Bearer providers so OIDC providers get priority.
		providers.NewGitHubProvider(database.DB),
	}

	for _, p := range providerList {
		if err := registry.Register(ctx, p); err != nil {
			log.Fatalf("auth: %v", err)
		}
	}

	if err := registry.Ready(); err != nil {
		log.Fatalf("auth: %v", err)
	}

	tokenHandler := handlers.NewTokenHandler(registry, database.DB, cfg)
	apiKeyHandler := handlers.NewAPIKeyHandler(database.DB)
	sessionHandler := handlers.NewSessionHandler(database.DB, cfg)
	userHandler := handlers.NewUserHandler(database.DB, cfg.InternalAPISecret)

	r := gin.Default()

	// Internal service-to-service — protected by X-Internal-Token header.
	r.POST("/internal/users", userHandler.Create)

	// Public — no auth required.
	r.POST("/auth", tokenHandler.Issue)     // credential → new JWT
	r.POST("/token", tokenHandler.Validate) // JWT → identity + expiry

	// SAML SP endpoints — activated when SAML_IDP_METADATA_URL is set.
	if cfg.SAMLIDPMetadataURL != "" {
		saml, err := samlhandler.New(database.DB, cfg)
		if err != nil {
			log.Fatalf("saml: %v", err)
		}
		r.GET("/saml/metadata", saml.Metadata)
		r.GET("/saml/login", saml.InitiateLogin)
		r.POST("/saml/acs", saml.ACS)
	}

	// Protected — identity injected by AuthMiddleware.
	protected := r.Group("/")
	protected.Use(middleware.AuthMiddleware(registry))

	// enforcer is nil when RBAC is disabled; MeHandler and Check use it optionally.
	var enforcer *casbin.Enforcer
	if cfg.RBACEnabled {
		var err error
		enforcer, err = rbac.NewEnforcer(database.DB, rbac.MatchMode(cfg.RBACMatchMode))
		if err != nil {
			log.Fatalf("rbac: failed to initialise enforcer: %v", err)
		}
		protected.Use(middleware.AuthzMiddleware(enforcer, cfg.RBACSuperAdmins))

		rbacHandler := handlers.NewRBACHandler(enforcer)
		protected.POST("/rbac/roles", rbacHandler.AssignRole)
		protected.DELETE("/rbac/roles", rbacHandler.RemoveRole)
		protected.POST("/rbac/permissions", rbacHandler.AddPermission)
		protected.DELETE("/rbac/permissions", rbacHandler.RemovePermission)
		protected.GET("/rbac/users/:id/roles", rbacHandler.GetUserRoles)
		protected.GET("/rbac/roles/:role/permissions", rbacHandler.GetRolePermissions)
		protected.POST("/rbac/check", rbacHandler.Check)

		// Resource hierarchy endpoints are only meaningful in hierarchy mode.
		if cfg.RBACMatchMode == string(rbac.MatchHierarchy) {
			protected.POST("/rbac/resources", rbacHandler.AddResourceLink)
			protected.DELETE("/rbac/resources", rbacHandler.RemoveResourceLink)
		}
	}

	meHandler := handlers.NewMeHandler(enforcer, cfg.RBACSuperAdmins)
	protected.GET("/me", meHandler.Get)

	protected.POST("/api-keys", apiKeyHandler.Create)
	protected.GET("/api-keys", apiKeyHandler.List)
	protected.DELETE("/api-keys/:id", apiKeyHandler.Revoke)

	protected.POST("/sessions", sessionHandler.Create)
	protected.GET("/sessions", sessionHandler.List)
	protected.DELETE("/sessions/:id", sessionHandler.Revoke)

	r.Run(":" + cfg.Port)
}
