package handlers

import (
	"encoding/json"
	"fmt"
	"identify/config"
	"identify/models"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSessionHandler_Create(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.POST("/sessions", h.Create)

	req, _ := http.NewRequest(http.MethodPost, "/sessions", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("got %d, want 201; body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["token"] == nil || resp["token"] == "" {
		t.Error("response should contain token")
	}
	if resp["expires_at"] == nil {
		t.Error("response should contain expires_at")
	}

	var count int64
	db.Model(&models.Credential{}).Where("identity_id = ? AND type = ?", id.ID, models.CredentialSession).Count(&count)
	if count != 1 {
		t.Errorf("expected 1 session in DB, got %d", count)
	}
}

func TestSessionHandler_List_Empty(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.GET("/sessions", h.List)

	req, _ := http.NewRequest(http.MethodGet, "/sessions", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", w.Code)
	}
	var sessions []interface{}
	json.NewDecoder(w.Body).Decode(&sessions)
	if len(sessions) != 0 {
		t.Errorf("expected empty list, got %d", len(sessions))
	}
}

func TestSessionHandler_List_WithSessions(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	db.Create(&models.Credential{Type: models.CredentialSession, Value: "s1", IdentityID: id.ID})
	db.Create(&models.Credential{Type: models.CredentialSession, Value: "s2", IdentityID: id.ID})
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.GET("/sessions", h.List)

	req, _ := http.NewRequest(http.MethodGet, "/sessions", nil)
	engine.ServeHTTP(w, req)

	var sessions []interface{}
	json.NewDecoder(w.Body).Decode(&sessions)
	if len(sessions) != 2 {
		t.Errorf("expected 2 sessions, got %d", len(sessions))
	}
}

func TestSessionHandler_Revoke_Valid(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cred := models.Credential{Type: models.CredentialSession, Value: "sess-to-revoke", IdentityID: id.ID}
	db.Create(&cred)
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/sessions/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("/sessions/%d", cred.ID), nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("got %d, want 204", w.Code)
	}
}

func TestSessionHandler_Revoke_NotFound(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/sessions/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, "/sessions/9999", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("got %d, want 404", w.Code)
	}
}

func TestSessionHandler_Revoke_InvalidID(t *testing.T) {
	db := testDB(t)
	id := seedIdentity(t, db, "alice")
	cfg := &config.Config{TokenLifetimeSeconds: 3600}
	h := NewSessionHandler(db, cfg)

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)
	engine.Use(injectIdentity(&id))
	engine.DELETE("/sessions/:id", h.Revoke)

	req, _ := http.NewRequest(http.MethodDelete, "/sessions/abc", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("got %d, want 400", w.Code)
	}
}
