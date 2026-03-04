// apitest spins up the identify server against a temporary SQLite database,
// runs a suite of HTTP tests against the /auth, /token, and /me endpoints,
// then shuts the server down and removes the temp database.
//
// Usage:
//
//	go run ./scripts/apitest
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"identify/models"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	testPort     = "19080" // isolated port — won't clash with the dev server on 8080
	testSecret   = "apitest-jwt-secret"
	testUser     = "testuser"
	testPassword = "testpass"
)

var baseURL = "http://localhost:" + testPort

func main() {
	passed, failed := 0, 0
	run := func(name string, fn func() error) {
		if err := fn(); err != nil {
			fmt.Printf("FAIL  %s\n      %v\n", name, err)
			failed++
		} else {
			fmt.Printf("PASS  %s\n", name)
			passed++
		}
	}

	// ── 1. Temp database ─────────────────────────────────────────────────────
	dbPath := filepath.Join(os.TempDir(), fmt.Sprintf("identify_apitest_%d.db", time.Now().UnixNano()))
	defer os.Remove(dbPath)

	if err := seedDB(dbPath); err != nil {
		fatalf("seed db: %v", err)
	}

	// ── 2. Start server ───────────────────────────────────────────────────────
	cmd := exec.Command("go", "run", "main.go")
	cmd.Env = append(os.Environ(),
		"ENABLED_PROVIDERS=basic,jwt",
		"JWT_SECRET="+testSecret,
		"DB_DRIVER=sqlite",
		"DATABASE_URL="+dbPath,
		"PORT="+testPort,
		"GIN_MODE=release", // suppress gin request logs
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		fatalf("start server: %v", err)
	}
	defer cmd.Process.Kill()

	if err := waitForServer(baseURL+"/me", 30*time.Second); err != nil {
		fatalf("server did not become ready: %v", err)
	}
	fmt.Println("Server ready — running tests\n")

	// ── 3. Test suite ─────────────────────────────────────────────────────────
	var issuedToken string // set by the basic-auth test; used by subsequent tests

	// ── POST /auth ────────────────────────────────────────────────────────────
	run("POST /auth — no Authorization header → 401", func() error {
		resp, err := http.Post(baseURL+"/auth", "", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return expectStatus(resp, http.StatusUnauthorized)
	})

	run("POST /auth — wrong password → 401", func() error {
		resp, err := doPost("/auth", basicHeader(testUser, "wrongpassword"))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return expectStatus(resp, http.StatusUnauthorized)
	})

	run("POST /auth — Basic auth (correct) → 200 + token", func() error {
		resp, err := doPost("/auth", basicHeader(testUser, testPassword))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := expectStatus(resp, http.StatusOK); err != nil {
			return err
		}
		var body struct {
			Token     string `json:"token"`
			TokenType string `json:"token_type"`
			ExpiresIn int    `json:"expires_in"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		if body.Token == "" {
			return fmt.Errorf("token is empty")
		}
		if body.TokenType != "Bearer" {
			return fmt.Errorf("token_type = %q, want %q", body.TokenType, "Bearer")
		}
		if body.ExpiresIn <= 0 {
			return fmt.Errorf("expires_in = %d, want > 0", body.ExpiresIn)
		}
		issuedToken = body.Token
		return nil
	})

	run("POST /auth — Bearer JWT (token refresh) → 200 + new token", func() error {
		if issuedToken == "" {
			return fmt.Errorf("skipped: no token from basic-auth test")
		}
		resp, err := doPost("/auth", "Bearer "+issuedToken)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := expectStatus(resp, http.StatusOK); err != nil {
			return err
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		if body.Token == "" {
			return fmt.Errorf("token is empty")
		}
		return nil
	})

	// ── POST /token ───────────────────────────────────────────────────────────
	run("POST /token — no Authorization header → 401", func() error {
		resp, err := http.Post(baseURL+"/token", "", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return expectStatus(resp, http.StatusUnauthorized)
	})

	run("POST /token — invalid JWT → 401", func() error {
		resp, err := doPost("/token", "Bearer not.a.real.token")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return expectStatus(resp, http.StatusUnauthorized)
	})

	run("POST /token — valid JWT → 200 + identity + expires_at", func() error {
		if issuedToken == "" {
			return fmt.Errorf("skipped: no token from basic-auth test")
		}
		resp, err := doPost("/token", "Bearer "+issuedToken)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := expectStatus(resp, http.StatusOK); err != nil {
			return err
		}
		var body struct {
			Valid     bool             `json:"valid"`
			Identity  models.Identity  `json:"identity"`
			ExpiresAt *time.Time       `json:"expires_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		if !body.Valid {
			return fmt.Errorf("valid = false, want true")
		}
		if body.Identity.PrimaryIdentifier != testUser {
			return fmt.Errorf("PrimaryIdentifier = %q, want %q", body.Identity.PrimaryIdentifier, testUser)
		}
		if body.ExpiresAt == nil {
			return fmt.Errorf("expires_at is nil")
		}
		return nil
	})

	// ── GET /me ───────────────────────────────────────────────────────────────
	run("GET /me — Bearer JWT → 200 + correct identity", func() error {
		if issuedToken == "" {
			return fmt.Errorf("skipped: no token from basic-auth test")
		}
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/me", nil)
		req.Header.Set("Authorization", "Bearer "+issuedToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := expectStatus(resp, http.StatusOK); err != nil {
			return err
		}
		var identity models.Identity
		if err := json.NewDecoder(resp.Body).Decode(&identity); err != nil {
			return fmt.Errorf("decode identity: %w", err)
		}
		if identity.PrimaryIdentifier != testUser {
			return fmt.Errorf("PrimaryIdentifier = %q, want %q", identity.PrimaryIdentifier, testUser)
		}
		return nil
	})

	run("GET /me — no Authorization header → 401", func() error {
		resp, err := http.Get(baseURL + "/me")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return expectStatus(resp, http.StatusUnauthorized)
	})

	// ── 4. Summary ────────────────────────────────────────────────────────────
	fmt.Printf("\n%d passed, %d failed\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func seedDB(path string) error {
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return err
	}
	if err := db.AutoMigrate(&models.Identity{}, &models.Credential{}, &models.ProviderLink{}); err != nil {
		return err
	}
	identity := models.Identity{PrimaryIdentifier: testUser}
	if err := db.Create(&identity).Error; err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		return err
	}
	return db.Create(&models.Credential{
		Type:       models.CredentialBasic,
		Value:      testUser,
		Secret:     string(hash),
		IdentityID: identity.ID,
	}).Error
}

// waitForServer polls url until it gets any HTTP response (even 401 means the
// server is up) or until timeout is exceeded.
func waitForServer(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %v", timeout)
}

func doPost(path, authHeader string) (*http.Response, error) {
	req, _ := http.NewRequest(http.MethodPost, baseURL+path, nil)
	req.Header.Set("Authorization", authHeader)
	return http.DefaultClient.Do(req)
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func expectStatus(resp *http.Response, want int) error {
	if resp.StatusCode != want {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d, want %d — body: %s", resp.StatusCode, want, body)
	}
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "fatal: "+format+"\n", args...)
	os.Exit(1)
}
