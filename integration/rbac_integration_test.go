package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// postWithMethod sends a request with an arbitrary method and a JSON body.
// Used for DELETE endpoints that require a request body (e.g. DELETE /rbac/permissions).
func postWithMethod(
	engine *gin.Engine,
	method, path string,
	body map[string]any,
	authHeader string,
) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// TestRBAC_FullFlow exercises the complete RBAC lifecycle through the HTTP layer:
//
//  1. Superadmin assigns a role and adds a permission.
//  2. Regular user gains access on the permitted resource.
//  3. Domain isolation: a role in "acme" doesn't grant access via "global".
//  4. Removing the permission reverts access.
func TestRBAC_FullFlow(t *testing.T) {
	db := testRBACDB(t)

	engine, _, _ := buildServer(t, serverOpts{
		enabledProviders: "basic",
		jwtSecret:        testJWTSecret,
		rbacEnabled:      true,
		rbacMatchMode:    "exact",
		superAdmins:      map[string]bool{"admin@example.com": true},
		db:               db,
	})

	seedBasicCredential(t, db, "admin@example.com", "adminpass")
	seedBasicCredential(t, db, "alice@example.com", "alicepass")

	adminAuth := basicHeader("admin@example.com", "adminpass")
	aliceAuth := basicHeader("alice@example.com", "alicepass")

	// Superadmin always bypasses RBAC.
	if w := get(engine, "/me", map[string]string{"Authorization": adminAuth}); w.Code != http.StatusOK {
		t.Fatalf("superadmin GET /me: got %d, want 200", w.Code)
	}

	// Alice has no role → denied.
	if w := get(engine, "/me", map[string]string{"Authorization": aliceAuth}); w.Code != http.StatusForbidden {
		t.Fatalf("alice before role: got %d, want 403", w.Code)
	}

	// Assign alice "viewer" in "acme" domain.
	assignW := post(engine, "/rbac/roles", map[string]any{
		"user":   "alice@example.com",
		"role":   "viewer",
		"domain": "acme",
	}, adminAuth)
	if assignW.Code != http.StatusOK {
		t.Fatalf("assign role (acme): got %d\n%s", assignW.Code, assignW.Body.String())
	}

	// Grant viewer GET /me in "acme".
	post(engine, "/rbac/permissions", map[string]any{
		"role":     "viewer",
		"domain":   "acme",
		"resource": "/me",
		"action":   "GET",
	}, adminAuth)

	// Alice's identity has no IdentifierGroupName, so the middleware uses "global".
	// A role in "acme" must NOT grant access via "global" — domain isolation.
	if w := get(engine, "/me", map[string]string{"Authorization": aliceAuth}); w.Code != http.StatusForbidden {
		t.Errorf("alice with role in wrong domain: got %d, want 403 (domain isolation)", w.Code)
	}

	// Now assign alice "viewer" in "global" with GET /me permission.
	post(engine, "/rbac/roles", map[string]any{
		"user":   "alice@example.com",
		"role":   "viewer",
		"domain": "global",
	}, adminAuth)
	post(engine, "/rbac/permissions", map[string]any{
		"role":     "viewer",
		"domain":   "global",
		"resource": "/me",
		"action":   "GET",
	}, adminAuth)

	// Alice can reach /me.
	if w := get(engine, "/me", map[string]string{"Authorization": aliceAuth}); w.Code != http.StatusOK {
		t.Errorf("alice after global role: got %d, want 200\n%s", w.Code, w.Body.String())
	}

	// Alice still can't reach /api-keys (no permission).
	if w := get(engine, "/api-keys", map[string]string{"Authorization": aliceAuth}); w.Code != http.StatusForbidden {
		t.Errorf("alice GET /api-keys (no perm): got %d, want 403", w.Code)
	}

	// Remove the /me GET permission.
	removeW := postWithMethod(engine, http.MethodDelete, "/rbac/permissions", map[string]any{
		"role":     "viewer",
		"domain":   "global",
		"resource": "/me",
		"action":   "GET",
	}, adminAuth)
	if removeW.Code != http.StatusOK {
		t.Fatalf("remove permission: got %d\n%s", removeW.Code, removeW.Body.String())
	}

	// Alice is denied again.
	if w := get(engine, "/me", map[string]string{"Authorization": aliceAuth}); w.Code != http.StatusForbidden {
		t.Errorf("alice after permission removed: got %d, want 403", w.Code)
	}
}

// TestRBAC_SuperadminBypassesAllChecks verifies a superadmin is never 403'd.
func TestRBAC_SuperadminBypassesAllChecks(t *testing.T) {
	db := testRBACDB(t)

	engine, _, _ := buildServer(t, serverOpts{
		enabledProviders: "basic",
		jwtSecret:        testJWTSecret,
		rbacEnabled:      true,
		superAdmins:      map[string]bool{"root@example.com": true},
		db:               db,
	})

	seedBasicCredential(t, db, "root@example.com", "rootpass")
	authHeader := basicHeader("root@example.com", "rootpass")

	for _, path := range []string{"/me", "/api-keys", "/sessions"} {
		w := get(engine, path, map[string]string{"Authorization": authHeader})
		if w.Code == http.StatusForbidden {
			t.Errorf("superadmin %s: got 403, want anything but 403", path)
		}
	}
}

// TestRBAC_GetUserRoles verifies the role listing endpoint.
func TestRBAC_GetUserRoles(t *testing.T) {
	db := testRBACDB(t)

	engine, _, _ := buildServer(t, serverOpts{
		enabledProviders: "basic",
		jwtSecret:        testJWTSecret,
		rbacEnabled:      true,
		superAdmins:      map[string]bool{"admin@example.com": true},
		db:               db,
	})

	seedBasicCredential(t, db, "admin@example.com", "pass")
	seedBasicCredential(t, db, "alice@example.com", "pass")
	adminAuth := basicHeader("admin@example.com", "pass")

	post(engine, "/rbac/roles", map[string]any{
		"user":   "alice@example.com",
		"role":   "editor",
		"domain": "global",
	}, adminAuth)

	w := get(engine,
		fmt.Sprintf("/rbac/users/%s/roles?domain=global", "alice@example.com"),
		map[string]string{"Authorization": adminAuth},
	)
	if w.Code != http.StatusOK {
		t.Fatalf("GET user roles: got %d\n%s", w.Code, w.Body.String())
	}

	var resp map[string]any
	decodeJSON(t, w, &resp)
	roles, ok := resp["roles"]
	if !ok {
		t.Fatalf("response missing roles field: %s", w.Body.String())
	}
	roleList, ok := roles.([]any)
	if !ok || len(roleList) == 0 {
		t.Errorf("expected at least one role, got: %v", roles)
	}
}
