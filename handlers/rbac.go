package handlers

import (
	"net/http"

	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
)

// RBACHandler manages role and permission assignments via the Casbin enforcer.
type RBACHandler struct {
	enforcer *casbin.Enforcer
}

func NewRBACHandler(enforcer *casbin.Enforcer) *RBACHandler {
	return &RBACHandler{enforcer: enforcer}
}

// assignRoleReq is the request body for role assignment / removal.
type assignRoleReq struct {
	User   string `json:"user" binding:"required"`
	Role   string `json:"role" binding:"required"`
	Domain string `json:"domain" binding:"required"`
}

// permissionReq is the request body for permission creation / removal.
type permissionReq struct {
	Role     string `json:"role" binding:"required"`
	Domain   string `json:"domain" binding:"required"`
	Resource string `json:"resource" binding:"required"`
	Action   string `json:"action" binding:"required"`
}

// AssignRole POST /rbac/roles
// Body: {user, role, domain}
func (h *RBACHandler) AssignRole(c *gin.Context) {
	var req assignRoleReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	added, err := h.enforcer.AddRoleForUserInDomain(req.User, req.Role, req.Domain)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"added": added})
}

// RemoveRole DELETE /rbac/roles
// Body: {user, role, domain}
func (h *RBACHandler) RemoveRole(c *gin.Context) {
	var req assignRoleReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	removed, err := h.enforcer.DeleteRoleForUserInDomain(req.User, req.Role, req.Domain)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"removed": removed})
}

// AddPermission POST /rbac/permissions
// Body: {role, domain, resource, action}
func (h *RBACHandler) AddPermission(c *gin.Context) {
	var req permissionReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	added, err := h.enforcer.AddPolicy(req.Role, req.Domain, req.Resource, req.Action)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"added": added})
}

// RemovePermission DELETE /rbac/permissions
// Body: {role, domain, resource, action}
func (h *RBACHandler) RemovePermission(c *gin.Context) {
	var req permissionReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	removed, err := h.enforcer.RemovePolicy(req.Role, req.Domain, req.Resource, req.Action)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"removed": removed})
}

// GetUserRoles GET /rbac/users/:id/roles?domain=<domain>
func (h *RBACHandler) GetUserRoles(c *gin.Context) {
	user := c.Param("id")
	domain := c.Query("domain")
	if domain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain query parameter is required"})
		return
	}

	roles := h.enforcer.GetRolesForUserInDomain(user, domain)
	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

// GetRolePermissions GET /rbac/roles/:role/permissions?domain=<domain>
func (h *RBACHandler) GetRolePermissions(c *gin.Context) {
	role := c.Param("role")
	domain := c.Query("domain")
	if domain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain query parameter is required"})
		return
	}

	permissions := h.enforcer.GetPermissionsForUserInDomain(role, domain)
	c.JSON(http.StatusOK, gin.H{"permissions": permissions})
}

// checkReq is the request body for POST /rbac/check.
type checkReq struct {
	Subject  string `json:"subject" binding:"required"`
	Domain   string `json:"domain" binding:"required"`
	Resource string `json:"resource" binding:"required"`
	Action   string `json:"action" binding:"required"`
}

// Check POST /rbac/check
// Lets any authenticated caller (typically a backend service) ask whether a
// given subject may perform an action on a resource within a domain.
// Body: {subject, domain, resource, action}
// Response: {"allowed": true|false}
//
// This endpoint is itself subject to RBAC, so the calling service needs a
// policy that permits it (or must be a superadmin).
func (h *RBACHandler) Check(c *gin.Context) {
	var req checkReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	allowed, err := h.enforcer.Enforce(req.Subject, req.Domain, req.Resource, req.Action)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "check failed"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"allowed": allowed})
}

// resourceLinkReq is the request body for resource hierarchy link creation / removal.
// Used only when RBAC_MATCH_MODE=hierarchy.
type resourceLinkReq struct {
	Child  string `json:"child" binding:"required"`
	Parent string `json:"parent" binding:"required"`
}

// AddResourceLink POST /rbac/resources
// Registers child as a descendant of parent in the resource hierarchy (g2).
// A policy granting access to parent will then also cover child (and any of
// child's own descendants).
// Body: {child, parent}
func (h *RBACHandler) AddResourceLink(c *gin.Context) {
	var req resourceLinkReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	added, err := h.enforcer.AddNamedGroupingPolicy("g2", req.Child, req.Parent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"added": added})
}

// RemoveResourceLink DELETE /rbac/resources
// Removes the child→parent link from the resource hierarchy.
// Body: {child, parent}
func (h *RBACHandler) RemoveResourceLink(c *gin.Context) {
	var req resourceLinkReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	removed, err := h.enforcer.RemoveNamedGroupingPolicy("g2", req.Child, req.Parent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.enforcer.SavePolicy(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist policy"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"removed": removed})
}
