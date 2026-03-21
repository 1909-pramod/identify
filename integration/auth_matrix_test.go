package integration

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// makeTestJWT signs an HS256 JWT with the given secret and claims map.
// Claims may override sub, jti, iss, exp. Missing keys get defaults.
func makeTestJWT(t *testing.T, secret string, overrides map[string]any) string {
	t.Helper()
	jti := uuid.NewString()
	if v, ok := overrides["jti"]; ok {
		jti = v.(string)
	}
	sub := "test-user"
	if v, ok := overrides["sub"]; ok {
		sub = v.(string)
	}
	iss := "identify"
	if v, ok := overrides["iss"]; ok {
		iss = v.(string)
	}
	exp := time.Now().Add(time.Hour).Unix()
	if v, ok := overrides["exp"]; ok {
		exp = v.(int64)
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": sub,
		"jti": jti,
		"iss": iss,
		"iat": time.Now().Unix(),
		"exp": exp,
	})
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign test JWT: %v", err)
	}
	return signed
}

const testJWTSecret = "integration-test-secret-32-bytes!!"

// authCase pairs an ENABLED_PROVIDERS config with a seed function and the
// expected GET /me response code.
type authCase struct {
	name             string
	enabledProviders string
	seed             func(t *testing.T, db *gorm.DB) (headerName, headerValue string)
	wantStatus       int
}

func allAuthCases() []authCase {
	return []authCase{
		// ── Basic auth ────────────────────────────────────────────────────────
		{
			name:             "basic_valid",
			enabledProviders: "basic",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedBasicCredential(t, db, "alice", "s3cr3t")
				return "Authorization", basicHeader("alice", "s3cr3t")
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "basic_wrong_password",
			enabledProviders: "basic",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedBasicCredential(t, db, "alice", "correct")
				return "Authorization", basicHeader("alice", "wrong")
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:             "basic_unknown_user",
			enabledProviders: "basic",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				return "Authorization", basicHeader("ghost", "pass")
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── API key ───────────────────────────────────────────────────────────
		{
			name:             "apikey_valid",
			enabledProviders: "apikey",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedAPIKeyCredential(t, db, "bob", "my-secret-key-42")
				return "X-Api-Key", "my-secret-key-42"
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "apikey_unknown",
			enabledProviders: "apikey",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				return "X-Api-Key", "nonexistent-key"
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── Session ───────────────────────────────────────────────────────────
		{
			name:             "session_valid",
			enabledProviders: "session",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedSessionCredential(t, db, "carol", "session-token-xyz")
				return "Authorization", "Session session-token-xyz"
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "session_unknown_token",
			enabledProviders: "session",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				return "Authorization", "Session bad-token"
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── Internal JWT ──────────────────────────────────────────────────────
		{
			name:             "jwt_valid",
			enabledProviders: "jwt",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				_, signed := seedJWTCredential(t, db, "dave", testJWTSecret)
				return "Authorization", "Bearer " + signed
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "jwt_wrong_secret",
			enabledProviders: "jwt",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				// Token signed with a different secret — signature verification fails.
				signed := makeTestJWT(t, "different-secret-32-bytes-padding!!", nil)
				return "Authorization", "Bearer " + signed
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:             "jwt_jti_revoked",
			enabledProviders: "jwt",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				// Sign a token with a JTI that was never stored in the DB —
				// equivalent to a revoked token (JTI deleted).
				seedIdentity(t, db, "dave")
				signed := makeTestJWT(t, testJWTSecret, map[string]any{
					"sub": "dave",
					"jti": "never-stored-jti",
				})
				return "Authorization", "Bearer " + signed
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── No header ─────────────────────────────────────────────────────────
		{
			name:             "no_auth_header",
			enabledProviders: "basic",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				return "", ""
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── Provider disabled but credential supplied ─────────────────────────
		{
			name:             "basic_cred_only_apikey_enabled",
			enabledProviders: "apikey",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedBasicCredential(t, db, "eve", "pass")
				return "Authorization", basicHeader("eve", "pass")
			},
			wantStatus: http.StatusUnauthorized,
		},

		// ── Multiple providers active ─────────────────────────────────────────
		{
			name:             "multi_basic_wins",
			enabledProviders: "basic,apikey,session",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedBasicCredential(t, db, "frank", "pass123")
				return "Authorization", basicHeader("frank", "pass123")
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "multi_apikey_wins",
			enabledProviders: "basic,apikey,session",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedAPIKeyCredential(t, db, "grace", "apikey-abc")
				return "X-Api-Key", "apikey-abc"
			},
			wantStatus: http.StatusOK,
		},
		{
			name:             "multi_session_wins",
			enabledProviders: "basic,apikey,session",
			seed: func(t *testing.T, db *gorm.DB) (string, string) {
				seedSessionCredential(t, db, "heidi", "sess-tok")
				return "Authorization", "Session sess-tok"
			},
			wantStatus: http.StatusOK,
		},
	}
}

// TestAllAuthConfigs_GetMe runs GET /me for every auth configuration.
// Each sub-test gets its own server and database — they run in parallel.
func TestAllAuthConfigs_GetMe(t *testing.T) {
	for _, tc := range allAuthCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			engine, db, _ := buildServer(t, serverOpts{
				enabledProviders: tc.enabledProviders,
				jwtSecret:        testJWTSecret,
			})

			headerName, headerValue := tc.seed(t, db)

			headers := map[string]string{}
			if headerName != "" {
				headers[headerName] = headerValue
			}

			w := get(engine, "/me", headers)
			if w.Code != tc.wantStatus {
				t.Errorf("GET /me: got %d, want %d\nbody: %s",
					w.Code, tc.wantStatus, w.Body.String())
			}

			if tc.wantStatus == http.StatusOK {
				var resp map[string]any
				decodeJSON(t, w, &resp)
				if resp["primary_identifier"] == nil {
					t.Errorf("response missing primary_identifier: %s", w.Body.String())
				}
			}
		})
	}
}

// TestPostAuth_ExchangeCredentialForJWT verifies the POST /auth flow end-to-end:
// credential in → tracked JWT out → JWT works on protected endpoints.
func TestPostAuth_ExchangeCredentialForJWT(t *testing.T) {
	engine, db, _ := buildServer(t, serverOpts{
		enabledProviders: "basic,jwt",
		jwtSecret:        testJWTSecret,
	})
	seedBasicCredential(t, db, "alice", "password123")

	w := post(engine, "/auth", nil, basicHeader("alice", "password123"))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /auth: got %d, want 200\nbody: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Token     string `json:"token"`
		TokenType string `json:"token_type"`
		ExpiresIn int    `json:"expires_in"`
	}
	decodeJSON(t, w, &resp)

	if resp.Token == "" {
		t.Fatal("POST /auth: token is empty")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q, want Bearer", resp.TokenType)
	}
	if resp.ExpiresIn != 3600 {
		t.Errorf("expires_in: got %d, want 3600", resp.ExpiresIn)
	}

	// Issued JWT must work on a protected endpoint.
	w2 := get(engine, "/me", map[string]string{"Authorization": "Bearer " + resp.Token})
	if w2.Code != http.StatusOK {
		t.Errorf("GET /me with issued JWT: got %d, want 200\nbody: %s", w2.Code, w2.Body.String())
	}
}
