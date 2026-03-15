package handlers

import (
	"encoding/json"
	"identify/models"
	"identify/rbac"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func meTestEnforcer(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	return db
}

func TestMeHandler_Get_NoRBAC(t *testing.T) {
	identity := &models.Identity{
		PrimaryIdentifier:   "alice",
		IdentifierGroupName: "acme",
		IdentifierGroupType: "oidc",
		UserType:            "user",
	}
	identity.ID = 42

	h := NewMeHandler(nil, nil)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(identity))
	engine.GET("/me", h.Get)

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	if resp["primary_identifier"] != "alice" {
		t.Errorf("primary_identifier: got %v", resp["primary_identifier"])
	}
	if resp["identifier_group_name"] != "acme" {
		t.Errorf("identifier_group_name: got %v", resp["identifier_group_name"])
	}
	// No RBAC fields.
	if _, ok := resp["roles"]; ok {
		t.Error("roles should not appear when RBAC is disabled")
	}
	if _, ok := resp["is_super_admin"]; ok {
		t.Error("is_super_admin should not appear when RBAC is disabled")
	}
}

func TestMeHandler_Get_WithRBAC_Roles(t *testing.T) {
	db := meTestEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)

	_, _ = enforcer.AddPolicy("editor", "acme", "/me", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("bob", "editor", "acme")

	identity := &models.Identity{
		PrimaryIdentifier:   "bob",
		IdentifierGroupName: "acme",
	}

	h := NewMeHandler(enforcer, nil)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(identity))
	engine.GET("/me", h.Get)

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	roles, ok := resp["roles"].([]interface{})
	if !ok || len(roles) == 0 {
		t.Errorf("expected roles in response, got: %v", resp["roles"])
	}
	if roles[0] != "editor" {
		t.Errorf("expected role editor, got %v", roles[0])
	}
}

func TestMeHandler_Get_WithRBAC_SuperAdmin(t *testing.T) {
	db := meTestEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)
	superAdmins := map[string]bool{"alice": true}

	identity := &models.Identity{PrimaryIdentifier: "alice"}
	h := NewMeHandler(enforcer, superAdmins)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(identity))
	engine.GET("/me", h.Get)

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	if resp["is_super_admin"] != true {
		t.Errorf("is_super_admin: got %v, want true", resp["is_super_admin"])
	}
	if _, ok := resp["roles"]; ok {
		t.Error("superadmin response should not contain roles")
	}
}

func TestMeHandler_Get_EmptyDomainUsesGlobal(t *testing.T) {
	db := meTestEnforcer(t)
	enforcer, _ := rbac.NewEnforcer(db, rbac.MatchExact)

	_, _ = enforcer.AddRoleForUserInDomain("carol", "viewer", "global")
	identity := &models.Identity{PrimaryIdentifier: "carol"} // no IdentifierGroupName
	h := NewMeHandler(enforcer, nil)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(identity))
	engine.GET("/me", h.Get)

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	roles, _ := resp["roles"].([]interface{})
	if len(roles) == 0 || roles[0] != "viewer" {
		t.Errorf("expected [viewer] for global domain, got %v", roles)
	}
}

func TestMeHandler_Get_ExpiryField(t *testing.T) {
	expiry := time.Now().Add(time.Hour)
	identity := &models.Identity{
		PrimaryIdentifier: "alice",
		ExpiryAt:          &expiry,
	}
	h := NewMeHandler(nil, nil)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(identity))
	engine.GET("/me", h.Get)

	req, _ := http.NewRequest(http.MethodGet, "/me", nil)
	engine.ServeHTTP(w, req)

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["expiry_at"] == nil {
		t.Error("expiry_at should be present when identity has expiry")
	}
}
