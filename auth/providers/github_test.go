package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"identify/auth"
	"identify/models"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLooksLikeJWT(t *testing.T) {
	cases := []struct {
		input string
		want  bool
	}{
		// three base64url segments → looks like JWT
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abc", true},
		// opaque GitHub token
		{"ghp_1234567890abcdefghij", false},
		// only two parts
		{"part1.part2", false},
		// four parts
		{"a.b.c.d", false},
		// valid segments (header.payload.sig with real base64url)
		{"aGVhZGVy.cGF5bG9hZA.c2ln", true},
	}
	for _, tc := range cases {
		got := looksLikeJWT(tc.input)
		if got != tc.want {
			t.Errorf("looksLikeJWT(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestGitHubProvider_Metadata(t *testing.T) {
	p := NewGitHubProvider(nil)
	if p.Name() != "github" {
		t.Errorf("Name: got %q", p.Name())
	}
	if p.Prefix() != "Bearer " {
		t.Errorf("Prefix: got %q", p.Prefix())
	}
	if err := p.Init(context.Background()); err != nil {
		t.Errorf("Init: got %v", err)
	}
}

func TestGitHubProvider_Resolve_JWTSkip(t *testing.T) {
	p := NewGitHubProvider(nil)
	_ = p.Init(context.Background())

	// A JWT-shaped value (3 base64url segments) should return ErrSkip.
	jwtShaped := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
	_, err := p.Resolve(context.Background(), jwtShaped)
	if err != auth.ErrSkip {
		t.Errorf("JWT-shaped token: want ErrSkip, got %v", err)
	}
}

// mockGitHubServer returns a test server that responds to GET /user.
func mockGitHubServer(t *testing.T, statusCode int, body interface{}) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(statusCode)
		if body != nil {
			_ = json.NewEncoder(w).Encode(body)
		}
	}))
}

func githubProviderWithServer(t *testing.T, db interface{ Error() error }, srv *httptest.Server) *GitHubProvider {
	t.Helper()
	return nil // placeholder — see below for actual implementation
}

func TestGitHubProvider_Resolve_Valid_FirstLogin(t *testing.T) {
	db := testDB(t)

	srv := mockGitHubServer(t, http.StatusOK, map[string]interface{}{
		"id":    int64(42),
		"login": "octocat",
		"email": "octo@example.com",
		"name":  "The Octocat",
	})
	defer srv.Close()

	p := NewGitHubProvider(db)
	_ = p.Init(context.Background())
	// Override the API URL to point at our test server.
	p.client.Transport = rewriteHostTransport(srv.URL)

	got, err := p.Resolve(context.Background(), "ghp_opaquetoken")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != "octocat" {
		t.Errorf("PrimaryIdentifier: got %q", got.PrimaryIdentifier)
	}

	// Verify ProviderLink was created.
	var link models.ProviderLink
	if err := db.Where("provider = ? AND external_id = ?", "github", "42").First(&link).Error; err != nil {
		t.Errorf("ProviderLink not created: %v", err)
	}
}

func TestGitHubProvider_Resolve_Valid_SecondLogin(t *testing.T) {
	db := testDB(t)

	// Pre-seed identity + link (simulating a returning user).
	id := seedIdentity(t, db, "octocat")
	db.Create(&models.ProviderLink{
		Provider:   "github",
		ExternalID: "42",
		IdentityID: id.ID,
	})

	srv := mockGitHubServer(t, http.StatusOK, map[string]interface{}{
		"id":    int64(42),
		"login": "octocat-renamed",
		"email": "octo@example.com",
	})
	defer srv.Close()

	p := NewGitHubProvider(db)
	_ = p.Init(context.Background())
	p.client.Transport = rewriteHostTransport(srv.URL)

	got, err := p.Resolve(context.Background(), "ghp_opaquetoken")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Returns existing identity regardless of renamed login.
	if got.PrimaryIdentifier != "octocat" {
		t.Errorf("PrimaryIdentifier: got %q, want octocat", got.PrimaryIdentifier)
	}
}

func TestGitHubProvider_Resolve_Unauthorized(t *testing.T) {
	db := testDB(t)
	srv := mockGitHubServer(t, http.StatusUnauthorized, nil)
	defer srv.Close()

	p := NewGitHubProvider(db)
	_ = p.Init(context.Background())
	p.client.Transport = rewriteHostTransport(srv.URL)

	if _, err := p.Resolve(context.Background(), "ghp_badtoken"); err == nil {
		t.Error("expected error for 401 response")
	}
}

func TestGitHubProvider_Resolve_APIError(t *testing.T) {
	db := testDB(t)
	srv := mockGitHubServer(t, http.StatusServiceUnavailable, nil)
	defer srv.Close()

	p := NewGitHubProvider(db)
	_ = p.Init(context.Background())
	p.client.Transport = rewriteHostTransport(srv.URL)

	if _, err := p.Resolve(context.Background(), "ghp_sometoken"); err == nil {
		t.Error("expected error for non-200 response")
	}
}

// rewriteHostTransport is an http.RoundTripper that rewrites all requests to
// the given base URL, allowing us to intercept GitHub API calls in tests.
type rewriteTransport struct {
	base string
	rt   http.RoundTripper
}

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req2 := req.Clone(req.Context())
	req2.URL.Host = req.URL.Host
	req2.URL.Scheme = "http"
	// Replace just the scheme+host with the test server's base.
	req2.URL.Host = req.URL.Host // keep original — override below
	newURL := fmt.Sprintf("%s%s", r.base, req.URL.Path)
	parsed, _ := req.URL.Parse(newURL)
	req2.URL = parsed
	return r.rt.RoundTrip(req2)
}

func rewriteHostTransport(baseURL string) rewriteTransport {
	return rewriteTransport{base: baseURL, rt: http.DefaultTransport}
}
