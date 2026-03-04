package middleware

import (
	"identify/models"
	"net/http"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
)

// AuthzMiddleware enforces domain-scoped RBAC using Casbin.
// It must be applied after AuthMiddleware, which injects *models.Identity into context.
//
// The domain is taken from identity.IdentifierGroupName; identities with no
// group name are placed in the "global" domain.
//
// Superadmins (listed in RBAC_SUPERADMIN) bypass the policy check entirely.
func AuthzMiddleware(enforcer *casbin.Enforcer, superAdmins map[string]bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		identityVal, exists := c.Get("identity")
		if !exists {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}

		identity := identityVal.(*models.Identity)

		if superAdmins[identity.PrimaryIdentifier] {
			c.Next()
			return
		}

		domain := identity.IdentifierGroupName
		if domain == "" {
			domain = "global"
		}

		allowed, err := enforcer.Enforce(
			identity.PrimaryIdentifier,
			domain,
			c.Request.URL.Path,
			c.Request.Method,
		)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "authorization check failed"})
			return
		}
		if !allowed {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Forbidden"})
			return
		}

		c.Next()
	}
}
