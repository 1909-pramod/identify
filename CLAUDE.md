# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
go mod tidy        # Install/update dependencies
go run main.go     # Run the server (starts at :8080)
go build ./...     # Build all packages
go vet ./...       # Run static analysis
go test ./...      # Run tests
```

## Architecture

A modular Go authentication service acting as an auth layer for backend applications.
Uses **Gin** (HTTP framework) + **GORM** (ORM) + **SQLite**.

**Package layout:**
- `models/` — Three GORM models:
  - `Identity` — the canonical internal user record.
  - `Credential` — stores typed credentials (basic auth username + bcrypt hash, API keys, sessions). Has a `Secret` field for bcrypt password hashes.
  - `ProviderLink` — maps an external provider's stable `sub` claim to an `Identity`. One identity can have many provider links (e.g. same user via Google and GitHub).
- `database/` — Singleton `database.DB` (`*gorm.DB`), connects to `app.db` via SQLite.
- `auth/` — Pluggable provider system:
  - `provider.go` — `Provider` interface (`Name`, `Init`, `Prefix`, `Resolve`) + `ErrSkip` / `ErrDisabled` sentinels.
  - `registry.go` — `Registry` holds active providers, dispatches headers, supports prefix fallthrough via `ErrSkip`. `Register(ctx, p)` calls `Init`; `Ready()` enforces at least one active provider.
  - `basic.go` — `BasicProvider`: decodes `Basic base64(user:pass)`, bcrypt-verifies against `Credential.Secret`.
  - `jwt.go` — `JWTProvider`: validates HMAC-SHA256 signed JWTs; returns `ErrSkip` on RS256 (OIDC) tokens so the registry falls through.
  - `oidc.go` — `OIDCProvider`: generic OIDC/OAuth2 provider; validates tokens against the issuer's JWKS; auto-creates `Identity` + `ProviderLink` on first login.
  - `google.go` — `NewGoogleProvider(db, clientID)`: thin wrapper over `OIDCProvider` for `https://accounts.google.com`.
- `middleware/` — `AuthMiddleware(registry)` is a Gin handler that calls `registry.ResolveFromHeader` and injects `*models.Identity` into the Gin context under `"identity"`, or aborts with 401.
- `main.go` — Wires everything: connects DB, auto-migrates all models, builds the registry, registers all providers, calls `registry.Ready()`, and serves `GET /me`.

**Request flow:**
```
Request → AuthMiddleware
              │
              ▼
         registry.ResolveFromHeader(ctx, header)
              │
              ├─ "Basic ..."   → BasicProvider.Resolve  → DB lookup + bcrypt
              │
              ├─ "Bearer ..."  → JWTProvider.Resolve    → HMAC validate → sub → Identity
              │   (ErrSkip)  → OIDCProvider.Resolve   → peek iss → JWKS validate → ProviderLink → Identity
              │
              ▼
         c.Set("identity", *Identity)
              │
              ▼
         Route handler
```

**Provider registration lifecycle:**
```
NewXxxProvider(...)     // side-effect free, just stores config
    │
    ▼
registry.Register(ctx, p)
    │
    ├─ p.Name() not in ENABLED_PROVIDERS → silently skipped
    ├─ p.Init() == nil                   → added to registry
    ├─ p.Init() == ErrDisabled           → silently skipped (e.g. required secret unset)
    └─ p.Init() == other error           → log.Fatal (misconfigured, e.g. OIDC fetch failed)

registry.Ready()
    └─ no providers added → log.Fatal (server refuses to start)
```

## Environment variables

| Variable | Effect |
|---|---|
| `ENABLED_PROVIDERS` | Comma-separated list of provider names to activate (e.g. `jwt,basic,google`). If unset or empty, no providers are enabled and the server refuses to start. |
| `JWT_SECRET` | Required by the `jwt` provider. Provider self-disables if unset. |
| `GOOGLE_CLIENT_ID` | Required by the `google` provider. Provider self-disables if unset. |

## Adding a new auth provider

1. Create `auth/<name>.go` implementing the `Provider` interface:
   - `Name() string` — unique name used in `ENABLED_PROVIDERS` (e.g. `"github"`).
   - `Init(ctx) error` — check required config; return `ErrDisabled` if unset, initialise state (network calls etc.) if set.
   - `Prefix() string` — e.g. `"Bearer "`, `"ApiKey "`.
   - `Resolve(ctx, value) (*models.Identity, error)` — validate credential, return identity or `ErrSkip`.
2. Add a constructor `NewXxxProvider(db, ...config)`.
3. Append to the `providers` slice in `main.go` — no other file needs to change.
4. No DB migration needed for OIDC-style providers (they use `ProviderLink`). DB-backed credential types use the existing `credentials` table.

## Adding a new protected route

Register handlers after `r.Use(middleware.AuthMiddleware(registry))` in `main.go`:

```go
r.GET("/resource", func(c *gin.Context) {
    identity, _ := c.Get("identity")
    // identity is *models.Identity
})
```

## Key design decisions

- **JWT tokens are never stored in the DB.** `JWTProvider` validates the HMAC-SHA256 signature cryptographically; `OIDCProvider` validates against the issuer's JWKS. Only API keys and session tokens belong in the DB.
- **`ErrSkip` enables prefix sharing.** Both `JWTProvider` and `OIDCProvider` use `"Bearer "`. The JWT provider detects RS256 tokens and returns `ErrSkip`; the registry then tries the OIDC provider. The OIDC provider peeks the `iss` claim (zero network cost) before doing full validation.
- **OIDC providers auto-create identities.** `OIDCProvider.findOrCreateIdentity` creates an `Identity` and `ProviderLink` on first login, keyed by the provider's stable `sub` claim (not email, which can change).
- **`ENABLED_PROVIDERS` is the single on/off switch.** A provider whose name is absent from the list is never initialised, regardless of other env vars. This makes it explicit which providers are active in each environment.
- **`BasicProvider` has no required config.** Its `Init` always returns nil. To exclude it, omit `"basic"` from `ENABLED_PROVIDERS`.
