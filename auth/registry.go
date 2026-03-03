package auth

import (
	"context"
	"errors"
	"fmt"
	"identify/models"
	"strings"
)

// Registry dispatches Authorization headers to registered Providers.
//
// Providers are indexed by their header prefix at registration time, so
// ResolveFromHeader performs a single O(1) map lookup instead of scanning
// every provider on every request. Multiple providers can share a prefix
// (e.g. "Bearer " for both internal JWT and Google OIDC); they are tried
// in registration order, with ErrSkip causing fall-through to the next.
type Registry struct {
	byPrefix map[string][]Provider // prefix → ordered provider list; built in Register
	enabled  map[string]bool       // names from ENABLED_PROVIDERS; nil = none
}

// NewRegistry accepts the value of ENABLED_PROVIDERS (a comma-separated list
// of provider names) and builds the set of providers permitted to register.
// Pass config.C.EnabledProviders from main — the registry does not read env
// vars directly.
func NewRegistry(enabledProviders string) *Registry {
	return &Registry{
		byPrefix: make(map[string][]Provider),
		enabled:  parseEnabled(enabledProviders),
	}
}

// parseEnabled splits a comma-separated list of provider names into a set.
// Returns nil when the input is blank.
func parseEnabled(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	set := make(map[string]bool)
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			set[name] = true
		}
	}
	return set
}

// isEnabled reports whether the named provider is listed in ENABLED_PROVIDERS.
func (r *Registry) isEnabled(name string) bool {
	return r.enabled[name]
}

// Register checks ENABLED_PROVIDERS, then calls Init on the provider. If Init
// succeeds the provider is added to the registry.
//
//   - Provider not in ENABLED_PROVIDERS → silently skipped.
//   - Init returns ErrDisabled          → silently skipped.
//   - Init returns another error        → returned to caller (treat as fatal).
func (r *Registry) Register(ctx context.Context, p Provider) error {
	if !r.isEnabled(p.Name()) {
		return nil
	}
	err := p.Init(ctx)
	if errors.Is(err, ErrDisabled) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("provider %q: init failed: %w", p.Name(), err)
	}
	r.byPrefix[p.Prefix()] = append(r.byPrefix[p.Prefix()], p)
	return nil
}

// Ready returns an error if no providers were successfully registered.
// Call this after all Register calls and before starting the server.
func (r *Registry) Ready() error {
	if len(r.byPrefix) == 0 {
		return errors.New("no auth providers are enabled — set ENABLED_PROVIDERS to a comma-separated list of provider names (e.g. ENABLED_PROVIDERS=jwt,basic,google)")
	}
	return nil
}

// ResolveFromHeader resolves an Authorization header to an Identity.
//
// The scheme prefix (e.g. "Bearer ") is extracted from the header with a
// single string scan and used as a map key — O(1) lookup instead of iterating
// all providers. Providers sharing a prefix are tried in registration order;
// a provider returning ErrSkip causes fall-through to the next.
func (r *Registry) ResolveFromHeader(ctx context.Context, header string) (*models.Identity, error) {
	idx := strings.IndexByte(header, ' ')
	if idx < 0 {
		return nil, errors.New("unsupported authorization scheme")
	}
	prefix := header[:idx+1] // e.g. "Bearer "
	value := header[idx+1:]  // credential value after the space

	for _, p := range r.byPrefix[prefix] {
		identity, err := p.Resolve(ctx, value)
		if errors.Is(err, ErrSkip) {
			continue
		}
		return identity, err
	}
	return nil, errors.New("unsupported authorization scheme")
}
