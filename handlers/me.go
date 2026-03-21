package handlers

import (
	"identify/models"
	"net/http"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
)

// MeHandler serves GET /me.
// When RBAC is enabled (enforcer != nil) the response is enriched with the
// caller's roles in their domain and a superadmin flag.
type MeHandler struct {
	enforcer    *casbin.Enforcer // nil when RBAC is disabled
	superAdmins map[string]bool
}

func NewMeHandler(enforcer *casbin.Enforcer, superAdmins map[string]bool) *MeHandler {
	return &MeHandler{enforcer: enforcer, superAdmins: superAdmins}
}

// meResponse is the JSON shape returned by GET /me.
type meResponse struct {
	ID                  uint       `json:"id"`
	PrimaryIdentifier   string     `json:"primary_identifier"`
	IdentifierGroupName string     `json:"identifier_group_name,omitempty"`
	IdentifierGroupType string     `json:"identifier_group_type,omitempty"`
	UserType            string     `json:"user_type,omitempty"`
	ExpiryAt            *time.Time `json:"expiry_at,omitempty"`
	// RBAC fields — only present when RBAC_ENABLED=true
	Roles        []string `json:"roles,omitempty"`
	IsSuperAdmin bool     `json:"is_super_admin,omitempty"`
}

// Get handles GET /me.
func (h *MeHandler) Get(c *gin.Context) {
	identity := c.MustGet("identity").(*models.Identity)

	resp := meResponse{
		ID:                  identity.ID,
		PrimaryIdentifier:   identity.PrimaryIdentifier,
		IdentifierGroupName: identity.IdentifierGroupName,
		IdentifierGroupType: identity.IdentifierGroupType,
		UserType:            identity.UserType,
		ExpiryAt:            identity.ExpiryAt,
	}

	if h.enforcer != nil {
		if h.superAdmins[identity.PrimaryIdentifier] {
			resp.IsSuperAdmin = true
		} else {
			domain := identity.IdentifierGroupName
			if domain == "" {
				domain = "global"
			}
			resp.Roles = h.enforcer.GetRolesForUserInDomain(identity.PrimaryIdentifier, domain)
		}
	}

	c.JSON(http.StatusOK, resp)
}
