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
	"log"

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
		// Google OIDC — self-disables when GoogleClientID is empty.
		oidcprovider.NewGoogleProvider(database.DB, cfg.GoogleClientID),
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

	r := gin.Default()

	// Public — no auth required.
	r.POST("/auth", tokenHandler.Issue)    // credential → new JWT
	r.POST("/token", tokenHandler.Validate) // JWT → identity + expiry

	// Protected — identity injected by AuthMiddleware.
	protected := r.Group("/")
	protected.Use(middleware.AuthMiddleware(registry))
	protected.GET("/me", func(c *gin.Context) {
		identity, _ := c.Get("identity")
		c.JSON(200, identity)
	})

	r.Run(":" + cfg.Port)
}
