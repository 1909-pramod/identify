package auth

import (
	"context"
	"errors"
	"identify/models"
	"testing"
)

// stubProvider is a minimal Provider implementation for registry tests.
type stubProvider struct {
	name       string
	prefix     string
	initErr    error
	identity   *models.Identity
	resolveErr error
}

func (s *stubProvider) Name() string   { return s.name }
func (s *stubProvider) Prefix() string { return s.prefix }
func (s *stubProvider) Init(_ context.Context) error {
	return s.initErr
}
func (s *stubProvider) Resolve(_ context.Context, _ string) (*models.Identity, error) {
	if s.resolveErr != nil {
		return nil, s.resolveErr
	}
	return s.identity, nil
}

func TestNewRegistry(t *testing.T) {
	r := NewRegistry("jwt,basic")
	if r == nil {
		t.Fatal("NewRegistry returned nil")
	}
	if !r.isEnabled("jwt") || !r.isEnabled("basic") {
		t.Error("enabled providers not set correctly")
	}
	if r.isEnabled("google") {
		t.Error("google should not be enabled")
	}
}

func TestRegister_ProviderNotEnabled(t *testing.T) {
	r := NewRegistry("basic")
	p := &stubProvider{name: "jwt", prefix: "Bearer "}
	if err := r.Register(context.Background(), p); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.byPrefix) != 0 {
		t.Error("disabled provider should not be added to registry")
	}
}

func TestRegister_ErrDisabled(t *testing.T) {
	r := NewRegistry("jwt")
	p := &stubProvider{name: "jwt", prefix: "Bearer ", initErr: ErrDisabled}
	if err := r.Register(context.Background(), p); err != nil {
		t.Fatalf("ErrDisabled should be silently swallowed, got: %v", err)
	}
	if len(r.byPrefix) != 0 {
		t.Error("ErrDisabled provider should not be added")
	}
}

func TestRegister_InitError(t *testing.T) {
	r := NewRegistry("jwt")
	initErr := errors.New("network unreachable")
	p := &stubProvider{name: "jwt", prefix: "Bearer ", initErr: initErr}
	err := r.Register(context.Background(), p)
	if err == nil {
		t.Fatal("expected error from failed Init, got nil")
	}
}

func TestRegister_Success(t *testing.T) {
	r := NewRegistry("basic")
	p := &stubProvider{name: "basic", prefix: "Basic "}
	if err := r.Register(context.Background(), p); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.byPrefix["Basic "]) != 1 {
		t.Error("provider should be registered under its prefix")
	}
}

func TestReady_NoProviders(t *testing.T) {
	r := NewRegistry("basic")
	if err := r.Ready(); err == nil {
		t.Error("Ready() should error when no providers registered")
	}
}

func TestReady_WithProvider(t *testing.T) {
	r := NewRegistry("basic")
	p := &stubProvider{name: "basic", prefix: "Basic "}
	_ = r.Register(context.Background(), p)
	if err := r.Ready(); err != nil {
		t.Errorf("Ready() should succeed with a provider: %v", err)
	}
}

func TestResolveFromHeader_NoSpace(t *testing.T) {
	r := NewRegistry("basic")
	_, err := r.ResolveFromHeader(context.Background(), "noscheme")
	if err == nil {
		t.Error("expected error for header with no space")
	}
}

func TestResolveFromHeader_UnknownPrefix(t *testing.T) {
	r := NewRegistry("basic")
	p := &stubProvider{name: "basic", prefix: "Basic "}
	_ = r.Register(context.Background(), p)
	_, err := r.ResolveFromHeader(context.Background(), "Bearer sometoken")
	if err == nil {
		t.Error("expected error for unknown prefix")
	}
}

func TestResolveFromHeader_Valid(t *testing.T) {
	r := NewRegistry("basic")
	want := &models.Identity{PrimaryIdentifier: "alice"}
	p := &stubProvider{name: "basic", prefix: "Basic ", identity: want}
	_ = r.Register(context.Background(), p)

	got, err := r.ResolveFromHeader(context.Background(), "Basic dXNlcjpwYXNz")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != want.PrimaryIdentifier {
		t.Errorf("got %q, want %q", got.PrimaryIdentifier, want.PrimaryIdentifier)
	}
}

func TestResolveFromHeader_ErrSkipFallThrough(t *testing.T) {
	r := NewRegistry("jwt,oidc")
	skip := &stubProvider{name: "jwt", prefix: "Bearer ", resolveErr: ErrSkip}
	want := &models.Identity{PrimaryIdentifier: "oidcuser"}
	hit := &stubProvider{name: "oidc", prefix: "Bearer ", identity: want}

	_ = r.Register(context.Background(), skip)
	_ = r.Register(context.Background(), hit)

	got, err := r.ResolveFromHeader(context.Background(), "Bearer sometoken")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.PrimaryIdentifier != want.PrimaryIdentifier {
		t.Errorf("got %q, want %q", got.PrimaryIdentifier, want.PrimaryIdentifier)
	}
}

func TestParseEnabled_Empty(t *testing.T) {
	if m := parseEnabled(""); m != nil {
		t.Errorf("empty string should return nil, got %v", m)
	}
}

func TestParseEnabled_Whitespace(t *testing.T) {
	m := parseEnabled("  jwt , basic  ")
	if !m["jwt"] || !m["basic"] {
		t.Errorf("unexpected map: %v", m)
	}
}
