# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## README maintenance

Whenever you add, remove, or change a feature, endpoint, environment variable, or package, update `README.md` to keep it accurate. Specifically:

- **Features** section — add/remove bullet points for new capabilities
- **Environment variables** table — add any new `Variable | Required by | Effect when unset` rows
- **Endpoints** tables (Public / Protected / RBAC) — add new routes or remove deleted ones
- **Project structure** — reflect any new or renamed files/packages
- **Roadmap** — check off completed items with `[x]`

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
- `database/` — Singleton `database.DB` (`*gorm.DB`), connects to `app.db` via SQLite (or Postgres via `DB_DRIVER`/`DATABASE_URL`).
- `auth/` — Pluggable provider system:
  - `provider.go` — `Provider` interface (`Name`, `Init`, `Prefix`, `Resolve`) + `ErrSkip` / `ErrDisabled` sentinels.
  - `registry.go` — `Registry` holds active providers, dispatches headers, supports prefix fallthrough via `ErrSkip`. `Register(ctx, p)` calls `Init`; `Ready()` enforces at least one active provider.
  - `providers/basic.go` — `BasicProvider`: decodes `Basic base64(user:pass)`, bcrypt-verifies against `Credential.Secret`.
  - `providers/jwt.go` — `JWTProvider`: validates HMAC-SHA256 signed JWTs; returns `ErrSkip` on RS256 (OIDC) tokens so the registry falls through.
  - `providers/apikey.go` — `APIKeyProvider`: reads `X-Api-Key` header (middleware converts to synthetic `"X-Api-Key <token>"` prefix); DB lookup against `credentials` table.
  - `providers/session.go` — `SessionProvider`: reads `Authorization: Session <token>`; DB lookup against `credentials` table.
  - `providers/oidc/oidc.go` — `OIDCProvider`: generic OIDC/OAuth2 provider; validates tokens against the issuer's JWKS; auto-creates `Identity` + `ProviderLink` on first login.
  - `providers/oidc/google.go` — `NewGoogleProvider(db, clientID)`: thin wrapper over `OIDCProvider` for `https://accounts.google.com`.
- `config/` — `config.go` loads all env vars once at startup into a `*Config` struct. No `os.Getenv` calls outside this package.
- `handlers/` — Route handlers:
  - `token.go` — `POST /auth` (issue JWT) and `POST /token` (validate JWT).
  - `apikey.go` — API key CRUD (`POST/GET/DELETE /api-keys`).
  - `session.go` — Session CRUD (`POST/GET/DELETE /sessions`).
  - `rbac.go` — RBAC management (`POST/DELETE /rbac/roles`, `POST/DELETE /rbac/permissions`, `GET /rbac/users/:id/roles`, `GET /rbac/roles/:role/permissions`).
- `middleware/` — Gin middleware:
  - `auth.go` — `AuthMiddleware(registry)`: calls `registry.ResolveFromHeader`, injects `*models.Identity` into context under `"identity"`, or aborts 401.
  - `authz.go` — `AuthzMiddleware(enforcer, superAdmins)`: Casbin domain RBAC check; superadmins bypass; aborts 403 on denial. Applied after `AuthMiddleware` when `RBAC_ENABLED=true`.
- `rbac/` — `enforcer.go`: creates a Casbin enforcer with the domain RBAC model embedded as a string, backed by gorm-adapter (auto-creates `casbin_rule` table).
- `main.go` — Wires everything: connects DB, auto-migrates all models, builds the registry, registers all providers, calls `registry.Ready()`. Conditionally initialises RBAC enforcer and authz middleware. Routes: public `POST /auth` + `POST /token`, protected group with all other endpoints.

**Request flow (protected routes):**
```
Request → AuthMiddleware
              │
              ▼
         registry.ResolveFromHeader(ctx, header)
              │
              ├─ "Basic ..."   → BasicProvider.Resolve  → DB lookup + bcrypt
              │
              ├─ "Bearer ..."  → JWTProvider.Resolve    → HMAC validate
              │                     ├─ jti present → credentials table lookup (revocable)
              │                     └─ jti absent  → sub → Identity (backward compat)
              │   (ErrSkip)  → OIDCProvider.Resolve   → peek iss → JWKS validate → ProviderLink → Identity
              │
              ▼
         c.Set("identity", *Identity)
              │
              ▼
         Route handler
```

**Token issuance flow (`POST /token`):**
```
POST /token (Authorization: <any scheme>)
    │
    ▼
TokenHandler.IssueToken
    ├─ registry.ResolveFromHeader → *Identity
    ├─ uuid.NewString()           → jti
    ├─ jwt.NewWithClaims(HS256)   → signed token string
    ├─ db.Create(Credential{type:jwt, value:jti, expiry})
    └─ JSON {token, token_type, expires_in}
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
| `ENABLED_PROVIDERS` | Comma-separated list of provider names to activate (e.g. `jwt,basic,google,apikey,session`). If unset or empty, no providers are enabled and the server refuses to start. |
| `JWT_SECRET` | Required by the `jwt` provider and `POST /auth`. Provider self-disables if unset. |
| `GOOGLE_CLIENT_ID` | Required by the `google` provider. Provider self-disables if unset. |
| `TOKEN_LIFETIME_SECONDS` | Lifetime of JWTs issued by `POST /auth` and sessions. Defaults to `3600`. |
| `RBAC_ENABLED` | Set to `true` to enable Casbin RBAC enforcement. When unset/false, all authenticated requests pass through. |
| `RBAC_SUPERADMIN` | Comma-separated `PrimaryIdentifier` values that bypass all RBAC checks (e.g. `alice,bob`). |
| `DB_DRIVER` | Database backend: `sqlite` (default) or `postgres`. |
| `DATABASE_URL` | DSN for the selected driver. SQLite defaults to `app.db`. |
| `PORT` | HTTP listen port. Defaults to `8080`. |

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

Add handlers to the `protected` group in `main.go`:

```go
protected.GET("/resource", func(c *gin.Context) {
    identity, _ := c.Get("identity")
    // identity is *models.Identity
})
```

Public routes (no auth) go directly on `r` before the protected group.

## Key design decisions

- **`POST /token` issues jti-tracked JWTs.** Each token gets a UUID `jti` stored as a `Credential` row (`type=jwt, value=jti`). `JWTProvider.Resolve` branches on `jti` presence: jti path queries the DB (enabling revocation by deleting the row); no-jti path falls back to sub lookup for backward compat.
- **`ErrSkip` enables prefix sharing.** Both `JWTProvider` and `OIDCProvider` use `"Bearer "`. The JWT provider detects RS256 tokens and returns `ErrSkip`; the registry then tries the OIDC provider. The OIDC provider peeks the `iss` claim (zero network cost) before doing full validation.
- **OIDC providers auto-create identities.** `OIDCProvider.findOrCreateIdentity` creates an `Identity` and `ProviderLink` on first login, keyed by the provider's stable `sub` claim (not email, which can change).
- **`ENABLED_PROVIDERS` is the single on/off switch.** A provider whose name is absent from the list is never initialised, regardless of other env vars. This makes it explicit which providers are active in each environment.
- **`BasicProvider` has no required config.** Its `Init` always returns nil. To exclude it, omit `"basic"` from `ENABLED_PROVIDERS`.
- **All env vars loaded once in `config/`.** `config.Load()` is the only place `os.Getenv` is called; all other packages accept `*config.Config`.
