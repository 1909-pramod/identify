package handlers

import (
	"encoding/json"
	"fmt"
	"identify/rbac"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func testRBACEnforcer(t *testing.T) *gorm.DB {
	t.Helper()
	// Use a named shared-cache in-memory database so multiple connections (used
	// internally by gorm-adapter's SavePolicy) all see the same tables and data.
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := db.DB()
		sqlDB.Close()
	})
	return db
}

func TestRBACHandler_AssignRole(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/roles", h.AssignRole)

	body := `{"user":"alice","role":"editor","domain":"acme"}`
	req, _ := http.NewRequest(http.MethodPost, "/rbac/roles", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	roles := enforcer.GetRolesForUserInDomain("alice", "acme")
	if len(roles) == 0 || roles[0] != "editor" {
		t.Errorf("role not assigned: %v", roles)
	}
}

func TestRBACHandler_AssignRole_MissingField(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/roles", h.AssignRole)

	req, _ := http.NewRequest(http.MethodPost, "/rbac/roles", strings.NewReader(`{"user":"alice"}`))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("got %d, want 400", w.Code)
	}
}

func TestRBACHandler_RemoveRole(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	_, _ = enforcer.AddRoleForUserInDomain("alice", "editor", "acme")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.DELETE("/rbac/roles", h.RemoveRole)

	body := `{"user":"alice","role":"editor","domain":"acme"}`
	req, _ := http.NewRequest(http.MethodDelete, "/rbac/roles", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	roles := enforcer.GetRolesForUserInDomain("alice", "acme")
	if len(roles) != 0 {
		t.Errorf("role should be removed, got: %v", roles)
	}
}

func TestRBACHandler_AddPermission(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/permissions", h.AddPermission)

	body := `{"role":"viewer","domain":"acme","resource":"/me","action":"GET"}`
	req, _ := http.NewRequest(http.MethodPost, "/rbac/permissions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	perms := enforcer.GetPermissionsForUserInDomain("viewer", "acme")
	if len(perms) == 0 {
		t.Error("permission not added")
	}
}

func TestRBACHandler_RemovePermission(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	_, _ = enforcer.AddPolicy("viewer", "acme", "/me", "GET")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.DELETE("/rbac/permissions", h.RemovePermission)

	body := `{"role":"viewer","domain":"acme","resource":"/me","action":"GET"}`
	req, _ := http.NewRequest(http.MethodDelete, "/rbac/permissions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	perms := enforcer.GetPermissionsForUserInDomain("viewer", "acme")
	if len(perms) != 0 {
		t.Errorf("permission should be removed, got: %v", perms)
	}
}

func TestRBACHandler_GetUserRoles(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	_, _ = enforcer.AddRoleForUserInDomain("alice", "editor", "acme")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.GET("/rbac/users/:id/roles", h.GetUserRoles)

	req, _ := http.NewRequest(http.MethodGet, "/rbac/users/alice/roles?domain=acme", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}
	var resp map[string][]string
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp["roles"]) == 0 || resp["roles"][0] != "editor" {
		t.Errorf("expected [editor], got %v", resp["roles"])
	}
}

func TestRBACHandler_GetUserRoles_MissingDomain(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.GET("/rbac/users/:id/roles", h.GetUserRoles)

	req, _ := http.NewRequest(http.MethodGet, "/rbac/users/alice/roles", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("missing domain: got %d, want 400", w.Code)
	}
}

func TestRBACHandler_GetRolePermissions(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	_, _ = enforcer.AddPolicy("viewer", "acme", "/me", "GET")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.GET("/rbac/roles/:role/permissions", h.GetRolePermissions)

	req, _ := http.NewRequest(http.MethodGet, "/rbac/roles/viewer/permissions?domain=acme", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	perms := resp["permissions"].([]interface{})
	if len(perms) == 0 {
		t.Error("expected at least one permission")
	}
}

func TestRBACHandler_GetRolePermissions_MissingDomain(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.GET("/rbac/roles/:role/permissions", h.GetRolePermissions)

	req, _ := http.NewRequest(http.MethodGet, "/rbac/roles/viewer/permissions", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("missing domain: got %d, want 400", w.Code)
	}
}

func TestRBACHandler_Check_Allowed(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	_, _ = enforcer.AddPolicy("viewer", "acme", "/me", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("alice", "viewer", "acme")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/check", h.Check)

	body := `{"subject":"alice","domain":"acme","resource":"/me","action":"GET"}`
	req, _ := http.NewRequest(http.MethodPost, "/rbac/check", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	var resp map[string]bool
	json.NewDecoder(w.Body).Decode(&resp)
	if !resp["allowed"] {
		t.Error("expected allowed=true")
	}
}

func TestRBACHandler_Check_Denied(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchExact)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/check", h.Check)

	body := `{"subject":"alice","domain":"acme","resource":"/secret","action":"DELETE"}`
	req, _ := http.NewRequest(http.MethodPost, "/rbac/check", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	var resp map[string]bool
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["allowed"] {
		t.Error("expected allowed=false")
	}
}

func TestRBACHandler_AddResourceLink(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchHierarchy)
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.POST("/rbac/resources", h.AddResourceLink)

	body := `{"child":"/projects/alpha","parent":"/projects"}`
	req, _ := http.NewRequest(http.MethodPost, "/rbac/resources", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	// Grant on parent — should cascade to child.
	_, _ = enforcer.AddPolicy("viewer", "acme", "/projects", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("bob", "viewer", "acme")
	allowed, _ := enforcer.Enforce("bob", "acme", "/projects/alpha", "GET")
	if !allowed {
		t.Error("hierarchy not working after AddResourceLink")
	}
}

func TestRBACHandler_RemoveResourceLink(t *testing.T) {
	enforcer, _ := rbac.NewEnforcer(testRBACEnforcer(t), rbac.MatchHierarchy)
	_, _ = enforcer.AddNamedGroupingPolicy("g2", "/child", "/parent")
	h := NewRBACHandler(enforcer)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.DELETE("/rbac/resources", h.RemoveResourceLink)

	body := `{"child":"/child","parent":"/parent"}`
	req, _ := http.NewRequest(http.MethodDelete, "/rbac/resources", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}
}
