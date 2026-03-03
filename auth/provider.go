package auth

import (
	"context"
	"errors"

	"identify/models"
)

// ErrSkip is returned by Resolve when the credential is not intended for this
// provider (e.g. wrong issuer, wrong signing algorithm). The Registry will
// try the next registered provider with the same prefix.
var ErrSkip = errors.New("provider: not for this provider")

// ErrDisabled is returned by Init when the provider is intentionally inactive
// because its required configuration (e.g. an env var) is not set.
// The Registry silently skips disabled providers — it is not an error.
var ErrDisabled = errors.New("provider: disabled")

// Provider handles one authorization scheme.
// Implement this interface to add a new credential type.
type Provider interface {
	// Name returns the unique identifier for this provider used in
	// ENABLED_PROVIDERS (e.g. "jwt", "basic", "google").
	Name() string

	// Init checks whether the provider should be active and performs any
	// one-time startup work (e.g. fetching JWKS from a remote endpoint).
	//
	//   - Return nil          → enabled; the provider is added to the registry.
	//   - Return ErrDisabled  → not configured; silently skipped.
	//   - Return any other error → initialisation failed; logged, not added.
	Init(ctx context.Context) error

	// Prefix returns the Authorization header prefix this provider owns,
	// including the trailing space (e.g. "Bearer ", "Basic ").
	Prefix() string

	// Resolve validates the credential value extracted from the header and
	// returns the associated Identity on success.
	// Return ErrSkip if the credential belongs to a different provider.
	Resolve(ctx context.Context, value string) (*models.Identity, error)
}
