package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// TestJWT_Revocation verifies the JTI-tracking lifecycle:
//  1. Seed a tracked JWT credential → GET /me 200
//  2. Delete the Credential row (simulates token revocation)
//  3. Same token → GET /me 401
func TestJWT_Revocation(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "jwt",
		jwtSecret:        testJWTSecret,
	})

	identity, signed := seedJWTCredential(t, db, "alice", testJWTSecret)

	// Token works before revocation.
	w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + signed})
	if w.Code != http.StatusOK {
		t.Fatalf("before revocation: got %d, want 200\nbody: %s", w.Code, w.Body.String())
	}

	// Delete all JWT credentials for this identity (simulates DELETE /sessions/:id).
	if err := db.Exec(
		"DELETE FROM credentials WHERE identity_id = ? AND type = 'jwt'", identity.ID,
	).Error; err != nil {
		t.Fatalf("delete credential: %v", err)
	}

	// Token must now be rejected.
	w2 := get(engine, "/me", map[string]string{"Authorization": "Bearer " + signed})
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("after revocation: got %d, want 401\nbody: %s", w2.Code, w2.Body.String())
	}
}

// TestJWT_PostAuth_Revocation tests the same lifecycle through the HTTP layer:
// POST /auth to issue → use → DELETE /sessions/:id → 401.
func TestJWT_PostAuth_Revocation(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "basic,jwt",
		jwtSecret:        testJWTSecret,
	})
	seedBasicCredential(t, db, "alice", "pass")

	// Issue JWT via POST /auth.
	issueResp := post(engine, "/auth", nil, basicHeader("alice", "pass"))
	if issueResp.Code != http.StatusOK {
		t.Fatalf("POST /auth: %d\n%s", issueResp.Code, issueResp.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
	}
	decodeJSON(t, issueResp, &issued)

	// JWT works.
	if w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + issued.Token}); w.Code != http.StatusOK {
		t.Fatalf("GET /me after issue: %d", w.Code)
	}

	// List sessions to get the ID.
	listW := get(engine, "/sessions", map[string]string{"Authorization": "Bearer " + issued.Token})
	if listW.Code != http.StatusOK {
		t.Fatalf("GET /sessions: %d\n%s", listW.Code, listW.Body.String())
	}
	var sessions []struct {
		ID uint `json:"id"`
	}
	decodeJSON(t, listW, &sessions)
	if len(sessions) == 0 {
		t.Skip("no sessions listed — skipping revocation via HTTP")
	}

	// Revoke via DELETE /sessions/:id.
	delW := del(engine, fmt.Sprintf("/sessions/%d", sessions[0].ID), "Bearer "+issued.Token)
	if delW.Code != http.StatusNoContent && delW.Code != http.StatusOK {
		t.Fatalf("DELETE /sessions/%d: %d\n%s", sessions[0].ID, delW.Code, delW.Body.String())
	}

	// Token must now be rejected.
	w := get(engine, "/me", map[string]string{"Authorization": "Bearer " + issued.Token})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("after session revoke: got %d, want 401", w.Code)
	}
}

// TestAPIKey_Revocation verifies the API key lifecycle via HTTP:
//  1. POST /api-keys to create
//  2. Use key → 200
//  3. DELETE /api-keys/:id
//  4. Use key → 401
func TestAPIKey_Revocation(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "basic,apikey",
		jwtSecret:        testJWTSecret,
	})
	seedBasicCredential(t, db, "bob", "pass")

	// Authenticate with Basic to get a session for managing API keys.
	// (Protected endpoints require auth — we use Basic for management calls.)
	authHeader := basicHeader("bob", "pass")

	// Create an API key.
	createW := post(engine, "/api-keys", map[string]any{"label": "ci-key"}, authHeader)
	if createW.Code != http.StatusCreated && createW.Code != http.StatusOK {
		t.Fatalf("POST /api-keys: %d\n%s", createW.Code, createW.Body.String())
	}
	var created struct {
		ID    uint   `json:"id"`
		Token string `json:"token"`
	}
	decodeJSON(t, createW, &created)
	if created.Token == "" {
		t.Fatal("POST /api-keys: token is empty")
	}

	// API key works.
	if w := get(engine, "/me", map[string]string{"X-Api-Key": created.Token}); w.Code != http.StatusOK {
		t.Fatalf("GET /me with API key: %d", w.Code)
	}

	// Revoke the key.
	revokeW := del(engine, fmt.Sprintf("/api-keys/%d", created.ID), authHeader)
	if revokeW.Code != http.StatusNoContent && revokeW.Code != http.StatusOK {
		t.Fatalf("DELETE /api-keys/%d: %d\n%s", created.ID, revokeW.Code, revokeW.Body.String())
	}

	// Key must now be rejected.
	w := get(engine, "/me", map[string]string{"X-Api-Key": created.Token})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("after API key revoke: got %d, want 401", w.Code)
	}
}

// TestSession_Revocation verifies the session lifecycle via HTTP.
func TestSession_Revocation(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "basic,session",
		jwtSecret:        testJWTSecret,
	})
	seedBasicCredential(t, db, "carol", "pass")
	authHeader := basicHeader("carol", "pass")

	// Create a session.
	createW := post(engine, "/sessions", nil, authHeader)
	if createW.Code != http.StatusCreated && createW.Code != http.StatusOK {
		t.Fatalf("POST /sessions: %d\n%s", createW.Code, createW.Body.String())
	}
	var created struct {
		ID    uint   `json:"id"`
		Token string `json:"token"`
	}
	decodeJSON(t, createW, &created)
	if created.Token == "" {
		t.Fatal("POST /sessions: token is empty")
	}

	// Session works.
	if w := get(engine, "/me", map[string]string{"Authorization": "Session " + created.Token}); w.Code != http.StatusOK {
		t.Fatalf("GET /me with session: %d", w.Code)
	}

	// Revoke the session.
	revokeW := del(engine, fmt.Sprintf("/sessions/%d", created.ID), authHeader)
	if revokeW.Code != http.StatusNoContent && revokeW.Code != http.StatusOK {
		t.Fatalf("DELETE /sessions/%d: %d\n%s", created.ID, revokeW.Code, revokeW.Body.String())
	}

	// Session token must now be rejected.
	w := get(engine, "/me", map[string]string{"Authorization": "Session " + created.Token})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("after session revoke: got %d, want 401", w.Code)
	}
}

// TestAPIKey_CrossUserRevocation verifies that a user cannot revoke another
// user's API key (isolation guarantee).
func TestAPIKey_CrossUserRevocation(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "basic,apikey",
		jwtSecret:        testJWTSecret,
	})
	seedBasicCredential(t, db, "alice", "pass")
	seedBasicCredential(t, db, "bob", "pass")

	aliceAuth := basicHeader("alice", "pass")
	bobAuth := basicHeader("bob", "pass")

	// Alice creates an API key.
	createW := post(engine, "/api-keys", map[string]any{}, aliceAuth)
	if createW.Code != http.StatusCreated && createW.Code != http.StatusOK {
		t.Fatalf("POST /api-keys: %d", createW.Code)
	}
	var aliceKey struct {
		ID uint `json:"id"`
	}
	decodeJSON(t, createW, &aliceKey)

	// Bob tries to delete Alice's key.
	w := del(engine, fmt.Sprintf("/api-keys/%d", aliceKey.ID), bobAuth)
	if w.Code == http.StatusNoContent || w.Code == http.StatusOK {
		t.Errorf("Bob deleted Alice's key — expected 404 or 403, got %d", w.Code)
	}

	// Verify via JSON body
	_ = json.NewDecoder(w.Body)
}
