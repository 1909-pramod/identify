package main

import (
	"context"
	"identify/auth"
	"identify/config"
	"identify/database"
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

	providers := []auth.Provider{
		// Internal JWT — registered first so it is tried before OIDC for Bearer tokens.
		auth.NewJWTProvider(database.DB, cfg.JWTSecret),
		// Basic auth.
		auth.NewBasicProvider(database.DB),
		// Google OIDC — self-disables when GoogleClientID is empty.
		auth.NewGoogleProvider(database.DB, cfg.GoogleClientID),
	}

	for _, p := range providers {
		if err := registry.Register(ctx, p); err != nil {
			log.Fatalf("auth: %v", err)
		}
	}

	if err := registry.Ready(); err != nil {
		log.Fatalf("auth: %v", err)
	}

	r := gin.Default()
	r.Use(middleware.AuthMiddleware(registry))

	r.GET("/me", func(c *gin.Context) {
		identity, _ := c.Get("identity")
		c.JSON(200, identity)
	})

	r.Run(":8080")
}
