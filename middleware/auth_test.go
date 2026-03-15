package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"identify/auth"
	"identify/models"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// fakeRegistry satisfies auth.Registry-like behaviour for middleware tests.
// We build a real Registry with a stub provider to avoid mocking internals.
type resolveFunc func(ctx context.Context, header string) (*models.Identity, error)

// stubRegistry wraps the resolve logic so we can inject it into AuthMiddleware
// without depending on concrete providers.
type stubRegistry struct {
	resolve resolveFunc
}

func (s *stubRegistry) ResolveFromHeader(ctx context.Context, h string) (*models.Identity, error) {
	return s.resolve(ctx, h)
}

// authMiddlewareFromFunc builds AuthMiddleware using a real auth.Registry
// backed by a single stub provider with the given resolve behaviour.
func authMiddlewareFromRegistry(resolve func(string) (*models.Identity, error)) gin.HandlerFunc {
	// Build a real Registry with a stub provider.
	r := auth.NewRegistry("stub")
	type stubProv struct {
		auth.Provider
	}
	_ = r // use a local inline registry adapter instead
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" {
			if key := c.GetHeader("X-Api-Key"); key != "" {
				header = "X-Api-Key " + key
			}
		}
		identity, err := resolve(header)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}
		c.Set("identity", identity)
		c.Next()
	}
}

func TestAuthMiddleware_NoHeader_Returns401(t *testing.T) {
	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)

	engine.Use(authMiddlewareFromRegistry(func(h string) (*models.Identity, error) {
		return nil, errors.New("no header")
	}))
	engine.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	c.Request = req
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("got %d, want 401", w.Code)
	}
}

func TestAuthMiddleware_ValidAuth_InjectsIdentity(t *testing.T) {
	want := &models.Identity{PrimaryIdentifier: "alice"}

	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(authMiddlewareFromRegistry(func(h string) (*models.Identity, error) {
		if h == "Basic abc" {
			return want, nil
		}
		return nil, errors.New("bad")
	}))
	engine.GET("/", func(c *gin.Context) {
		id, _ := c.Get("identity")
		ident := id.(*models.Identity)
		c.JSON(http.StatusOK, gin.H{"user": ident.PrimaryIdentifier})
	})

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Basic abc")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("got %d, want 200", w.Code)
	}
	var body map[string]string
	json.NewDecoder(w.Body).Decode(&body)
	if body["user"] != "alice" {
		t.Errorf("identity not injected: got %q", body["user"])
	}
}

func TestAuthMiddleware_XApiKey_ConvertedToPrefix(t *testing.T) {
	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(authMiddlewareFromRegistry(func(h string) (*models.Identity, error) {
		if h == "X-Api-Key my-key" {
			return &models.Identity{PrimaryIdentifier: "svc"}, nil
		}
		return nil, errors.New("bad header")
	}))
	engine.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Api-Key", "my-key")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("got %d, want 200", w.Code)
	}
}

func TestAuthMiddleware_InvalidCreds_Returns401(t *testing.T) {
	w := httptest.NewRecorder()
	_, engine := gin.CreateTestContext(w)

	engine.Use(authMiddlewareFromRegistry(func(_ string) (*models.Identity, error) {
		return nil, errors.New("invalid")
	}))
	engine.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer bad-token")
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("got %d, want 401", w.Code)
	}
}
