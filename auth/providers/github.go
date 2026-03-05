package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identify/auth"
	"identify/models"
	"net/http"
	"strings"
	"time"

	"gorm.io/gorm"
)

const githubUserAPI = "https://api.github.com/user"

// GitHubProvider authenticates GitHub OAuth user tokens by calling the GitHub
// API. It handles opaque Bearer tokens that are not JWTs — if the value looks
// like a JWT (three dot-separated base64 segments) it returns ErrSkip so the
// registry can try OIDC providers first.
//
// On first successful login the provider creates an Identity and a ProviderLink
// keyed by the GitHub user ID (stable across renames). No config is required
// beyond adding "github" to ENABLED_PROVIDERS.
type GitHubProvider struct {
	db     *gorm.DB
	client *http.Client
}

func NewGitHubProvider(db *gorm.DB) *GitHubProvider {
	return &GitHubProvider{db: db}
}

func (p *GitHubProvider) Name() string { return "github" }

func (p *GitHubProvider) Init(_ context.Context) error {
	p.client = &http.Client{Timeout: 10 * time.Second}
	return nil
}

func (p *GitHubProvider) Prefix() string { return "Bearer " }

func (p *GitHubProvider) Resolve(ctx context.Context, value string) (*models.Identity, error) {
	// If the token looks like a JWT (three base64url segments), skip — let OIDC
	// providers handle it. GitHub OAuth tokens are opaque strings.
	if looksLikeJWT(value) {
		return nil, auth.ErrSkip
	}

	user, err := p.fetchGitHubUser(ctx, value)
	if err != nil {
		return nil, err
	}

	return p.findOrCreateIdentity(user)
}

// githubUser holds the fields we use from the GitHub /user response.
type githubUser struct {
	ID    int64  `json:"id"`    // stable across username changes
	Login string `json:"login"` // e.g. "octocat"
	Email string `json:"email"` // may be empty if not public
	Name  string `json:"name"`
}

func (p *GitHubProvider) fetchGitHubUser(ctx context.Context, token string) (*githubUser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubUserAPI, nil)
	if err != nil {
		return nil, errors.New("github: failed to build request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, errors.New("github: API request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("github: invalid or expired token")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github: unexpected API status %d", resp.StatusCode)
	}

	var user githubUser
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, errors.New("github: failed to decode user response")
	}
	if user.ID == 0 {
		return nil, errors.New("github: user ID missing from response")
	}
	return &user, nil
}

func (p *GitHubProvider) findOrCreateIdentity(user *githubUser) (*models.Identity, error) {
	externalID := fmt.Sprintf("%d", user.ID)

	var link models.ProviderLink
	err := p.db.Preload("Identity").
		Where("provider = ? AND external_id = ?", "github", externalID).
		First(&link).Error
	if err == nil {
		if link.Identity.ExpiryAt != nil && link.Identity.ExpiryAt.Before(time.Now()) {
			return nil, errors.New("identity expired")
		}
		return &link.Identity, nil
	}

	// First login — create Identity keyed by GitHub login.
	identifier := user.Login
	if identifier == "" {
		identifier = externalID
	}

	identity := models.Identity{
		PrimaryIdentifier:   identifier,
		IdentifierGroupType: "oidc",
		IdentifierGroupName: "github",
	}
	if err := p.db.Create(&identity).Error; err != nil {
		return nil, errors.New("github: failed to create identity")
	}

	email := user.Email
	link = models.ProviderLink{
		Provider:   "github",
		ExternalID: externalID,
		Email:      email,
		IdentityID: identity.ID,
	}
	if err := p.db.Create(&link).Error; err != nil {
		return nil, errors.New("github: failed to create provider link")
	}

	return &identity, nil
}

// looksLikeJWT returns true when the value has the three-segment structure of
// a JWT (header.payload.signature), all base64url-encoded. This avoids calling
// the GitHub API for tokens that are meant for OIDC providers.
func looksLikeJWT(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if _, err := base64.RawURLEncoding.DecodeString(part); err != nil {
			return false
		}
	}
	return true
}
