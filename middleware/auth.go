package middleware

import (
	"identify/auth"
	"net/http"

	"github.com/gin-gonic/gin"
)

func AuthMiddleware(registry *auth.Registry) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" {
			if key := c.GetHeader("X-Api-Key"); key != "" {
				header = "X-Api-Key " + key
			}
		}

		identity, err := registry.ResolveFromHeader(c.Request.Context(), header)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}

		c.Set("identity", identity)
		c.Next()
	}
}
