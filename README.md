# identify

A modular authentication service that acts as an auth layer for backend applications.
Instead of integrating each service directly with Google, LDAP, SAML, or other providers,
backends integrate once with **identify** and let it handle provider complexity.

## Features

- **Pluggable provider system** — each auth scheme is a self-contained `Provider` that self-enables/disables based on config
- **Basic auth** — `Basic base64(username:password)` with bcrypt password verification
- **Token issuance** — `POST /token` exchanges any supported credential for an internally-issued HMAC-SHA256 JWT stored in the DB (enables revocation)
- **Internal JWT** — HMAC-SHA256 signed JWTs; tokens issued via `/token` are tracked by `jti` in the DB; legacy sub-only tokens remain backward compatible
- **Google OIDC** — Google ID tokens validated against Google's JWKS; identities auto-created on first login
- **Unified identity model** — all providers resolve to a single `Identity` struct injected into Gin context
- **External provider linking** — `ProviderLink` table maps external `sub` claims to internal identities; one user can link multiple providers
- **Safe startup** — server refuses to start if no providers are active

## Quick start

```bash
# Basic auth only
ENABLED_PROVIDERS=basic go run main.go

# Basic auth + internal JWTs
ENABLED_PROVIDERS=basic,jwt JWT_SECRET=your-secret go run main.go

# Basic auth + JWTs + Google OIDC
ENABLED_PROVIDERS=basic,jwt,google \
JWT_SECRET=your-secret \
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com \
go run main.go
```

Server starts at `http://localhost:8080`.

## Environment variables

`ENABLED_PROVIDERS` is the single on/off switch for all providers. Any provider
not listed is never initialised, even if its other env vars are set.

| Variable | Required by | Effect when unset |
|---|---|---|
| `ENABLED_PROVIDERS` | Registry | No providers active — server refuses to start |
| `JWT_SECRET` | `jwt` provider | Provider init returns `ErrDisabled` |
| `GOOGLE_CLIENT_ID` | `google` provider | Provider init returns `ErrDisabled` |
| `TOKEN_LIFETIME_SECONDS` | `POST /token` | Defaults to `3600` (1 hour) |

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/token` | Any scheme | Exchange any credential for an internally-issued JWT |
| `GET` | `/me` | Required | Returns the resolved `Identity` for the current request |

## Authentication schemes

### Basic auth

Credentials stored in the `credentials` table with `type = "basic"`.
`Value` = username, `Secret` = bcrypt hash of the password.

```
Authorization: Basic base64(username:password)
```

### Internal JWT (Bearer)

JWTs signed with `JWT_SECRET` using HMAC-SHA256. Obtain one by calling `POST /token`.

```
Authorization: Bearer <hs256-signed-jwt>
```

Tokens issued by `/token` include a `jti` (JWT ID) claim and are stored in the
`credentials` table, enabling future revocation by deleting or expiring the row.
Tokens without `jti` are validated by matching the `sub` claim to
`Identity.PrimaryIdentifier` (backward compatible).

### Token issuance

Exchange any credential for a long-lived internal JWT:

```bash
curl -X POST http://localhost:8080/token \
  -H "Authorization: Basic $(echo -n 'user:password' | base64)"
```

Response:

```json
{"token": "eyJ...", "token_type": "Bearer", "expires_in": 3600}
```

### Google OIDC (Bearer)

Standard Google ID tokens obtained via Google Sign-In. On first login, `identify`
automatically creates an `Identity` and a `ProviderLink` (keyed by Google's stable
`sub` claim). Subsequent logins resolve via the link.

```
Authorization: Bearer <google-id-token>
```

The service differentiates internal JWTs from Google tokens by inspecting the
signing algorithm (`HS256` vs `RS256`) and the `iss` claim — no extra header needed.

## Integrating with a backend

### Gin middleware

```go
import (
    "identify/auth"
    "identify/middleware"
)

// Point at your identify instance's registry, or embed identify as a library.
r.Use(middleware.AuthMiddleware(registry))

r.GET("/protected", func(c *gin.Context) {
    identity, _ := c.Get("identity")
    // identity is *models.Identity
})
```

### HTTP API

Any language can integrate by forwarding the `Authorization` header to identify
and using the resolved identity from `GET /me`.

## Adding a new provider

1. Implement `auth.Provider` in `auth/<name>.go`:
   ```go
   type MyProvider struct { ... }

   func (p *MyProvider) Name() string                    { return "myprovider" } // used in ENABLED_PROVIDERS
   func (p *MyProvider) Init(ctx context.Context) error  { ... } // return ErrDisabled or init error
   func (p *MyProvider) Prefix() string                  { return "MyScheme " }
   func (p *MyProvider) Resolve(ctx context.Context, value string) (*models.Identity, error) { ... }
   ```
2. Add it to the `providers` slice in `main.go` — nothing else changes.
3. Enable it by adding its name to `ENABLED_PROVIDERS`.

## Project structure

```
identify/
├── auth/
│   ├── provider.go      # Provider interface, ErrSkip, ErrDisabled
│   ├── registry.go      # Registry: Register, Ready, ResolveFromHeader
│   ├── basic.go         # Basic auth (bcrypt)
│   ├── jwt.go           # Internal HMAC-SHA256 JWT (jti + sub resolution)
│   ├── oidc.go          # Generic OIDC provider
│   └── google.go        # Google OIDC convenience constructor
├── config/
│   └── config.go        # All env var loading (single source of truth)
├── database/
│   └── db.go            # GORM + SQLite connection
├── handlers/
│   └── token.go         # POST /token — credential exchange → JWT issuance
├── middleware/
│   └── auth.go          # Gin AuthMiddleware
├── models/
│   ├── identity.go      # Identity model
│   ├── credential.go    # Credential model (basic auth, issued JWTs, API keys, sessions)
│   └── provider_link.go # ProviderLink model (external sub → Identity)
└── main.go
```

## Roadmap

- [x] Token issuance endpoints (exchange external token for internal JWT)
- [ ] API key + session management endpoints
- [ ] RBAC / access control (Casbin)
- [ ] Additional OIDC providers (GitHub, Azure AD, Okta)
- [ ] SAML provider
- [ ] Go SDK for embedding in other services
- [ ] PostgreSQL support for production deployments