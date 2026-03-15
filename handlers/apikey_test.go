package handlers

import (
	"encoding/json"
	"fmt"
	"identify/models"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAPIKeyHandler_Create(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.POST("/api-keys", h.Create)

	req, _ := http.NewRequest(http.MethodPost, "/api-keys", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("got %d, want 201; body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["token"] == nil || resp["token"] == "" {
		t.Error("response should contain token")
	}
	if resp["id"] == nil {
		t.Error("response should contain id")
	}

	// Verify DB row.
	var count int64
	db.Model(&models.Credential{}).Where("identity_id = ? AND type = ?", id.ID, models.CredentialAPIKey).Count(&count)
	if count != 1 {
		t.Errorf("expected 1 API key in DB, got %d", count)
	}
}

func TestAPIKeyHandler_Create_WithExpiry(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.POST("/api-keys", h.Create)

	body := strings.NewReader(`{"expires_in": 3600}`)
	req, _ := http.NewRequest(http.MethodPost, "/api-keys", body)
	req.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("got %d; body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["expires_at"] == nil {
		t.Error("response should contain expires_at when expires_in is set")
	}
}

func TestAPIKeyHandler_List_Empty(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.GET("/api-keys", h.List)

	req, _ := http.NewRequest(http.MethodGet, "/api-keys", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", w.Code)
	}
	var keys []interface{}
	json.NewDecoder(w.Body).Decode(&keys)
	if len(keys) != 0 {
		t.Errorf("expected empty list, got %d keys", len(keys))
	}
}

func TestAPIKeyHandler_List_WithKeys(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	db.Create(&models.Credential{Type: models.CredentialAPIKey, Value: "k1", IdentityID: id.ID})
	db.Create(&models.Credential{Type: models.CredentialAPIKey, Value: "k2", IdentityID: id.ID})
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.GET("/api-keys", h.List)

	req, _ := http.NewRequest(http.MethodGet, "/api-keys", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	var keys []interface{}
	json.NewDecoder(w.Body).Decode(&keys)
	if len(keys) != 2 {
		t.Errorf("expected 2 keys, got %d", len(keys))
	}
}

func TestAPIKeyHandler_List_DoesNotReturnTokenValue(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	db.Create(&models.Credential{Type: models.CredentialAPIKey, Value: "super-secret-key", IdentityID: id.ID})
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.GET("/api-keys", h.List)

	req, _ := http.NewRequest(http.MethodGet, "/api-keys", nil)
	engine.ServeHTTP(w, req)

	if strings.Contains(w.Body.String(), "super-secret-key") {
		t.Error("List should not expose token values")
	}
}

func TestAPIKeyHandler_Revoke_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cred := models.Credential{Type: models.CredentialAPIKey, Value: "key-to-revoke", IdentityID: id.ID}
	db.Create(&cred)
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/api-keys/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("/api-keys/%d", cred.ID), nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("got %d, want 204", w.Code)
	}

	var count int64
	db.Model(&models.Credential{}).Where("id = ?", cred.ID).Count(&count)
	if count != 0 {
		t.Error("credential should be deleted")
	}
}

func TestAPIKeyHandler_Revoke_NotFound(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/api-keys/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, "/api-keys/9999", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("got %d, want 404", w.Code)
	}
}

func TestAPIKeyHandler_Revoke_InvalidID(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/api-keys/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, "/api-keys/notanumber", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("got %d, want 400", w.Code)
	}
}

func TestAPIKeyHandler_Revoke_CrossUserDenied(t *testing.T) {
	db := testDB(t)
	alice := seedIdentity(t, db, "alice")
	bob := seedIdentity(t, db, "bob")

	// Create a key belonging to bob.
	cred := models.Credential{Type: models.CredentialAPIKey, Value: "bobs-key", IdentityID: bob.ID}
	db.Create(&cred)

	h := NewAPIKeyHandler(db)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&alice)) // alice tries to revoke bob's key
	engine.DELETE("/api-keys/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("/api-keys/%d", cred.ID), nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("cross-user revoke: got %d, want 404", w.Code)
	}
}
