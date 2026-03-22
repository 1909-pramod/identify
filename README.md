# identify

[![CI](https://github.com/1909-pramod/identify/actions/workflows/ci.yml/badge.svg)](https://github.com/1909-pramod/identify/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/1909-pramod/identify)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A modular authentication service that acts as an auth layer for backend applications.
Instead of integrating each service directly with Google, LDAP, SAML, or other providers,
backends integrate once with **identify** and let it handle provider complexity.

## Features

- **Pluggable provider system** — each auth scheme is a self-contained `Provider` that self-enables/disables based on config
- **Basic auth** — `Basic base64(username:password)` with bcrypt password verification
- **API keys** — opaque tokens via `X-Api-Key` header; full create/list/revoke lifecycle
- **Session tokens** — opaque tokens via `Authorization: Session <token>`; full create/list/revoke lifecycle
- **Token issuance** — `POST /auth` exchanges any supported credential for an internally-issued HMAC-SHA256 JWT stored in the DB (enables revocation)
- **Internal JWT** — HMAC-SHA256 signed JWTs; tokens issued via `/auth` are tracked by `jti` in the DB; legacy sub-only tokens remain backward compatible
- **Google OIDC** — Google ID tokens validated against Google's JWKS; identities auto-created on first login
- **Azure AD OIDC** — Azure AD ID tokens validated per-tenant; identities auto-created on first login
- **Okta OIDC** — Okta ID tokens validated against your org's JWKS; identities auto-created on first login
- **GitHub OAuth** — GitHub user OAuth tokens validated via the GitHub API; identities keyed by stable GitHub user ID
- **SAML 2.0** — SP-initiated SSO via any SAML 2.0 IdP (Okta, Azure AD, Auth0, etc.); issues internal JWT after assertion validation
- **Unified identity model** — all providers resolve to a single `Identity` struct injected into Gin context
- **External provider linking** — `ProviderLink` table maps external `sub` claims to internal identities; one user can link multiple providers
- **Domain RBAC** — Casbin-backed role-based access control scoped to each identity's group/tenant; opt-in via `RBAC_ENABLED`
- **Safe startup** — server refuses to start if no providers are active

## Quick start

### Docker / Podman (recommended)

```bash
# Clone and start with SQLite — zero external dependencies
git clone https://github.com/your-org/identify
cd identify
docker compose up -d        # or: podman compose up -d
```

The server starts at `http://localhost:8080` with `basic` and `jwt` providers enabled.
Set environment variables in `docker-compose.yml` to customise providers and secrets.

**Postgres** (optional):

```bash
docker compose --profile postgres up -d
```

### From source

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
| `AZURE_CLIENT_ID` | `azure` provider | Provider init returns `ErrDisabled` |
| `AZURE_TENANT_ID` | `azure` provider | Provider init returns `ErrDisabled` |
| `OKTA_CLIENT_ID` | `okta` provider | Provider init returns `ErrDisabled` |
| `OKTA_DOMAIN` | `okta` provider | Provider init returns `ErrDisabled` (e.g. `dev-12345.okta.com`) |
| `TOKEN_LIFETIME_SECONDS` | `POST /auth`, sessions | Defaults to `3600` (1 hour) |
| `RBAC_ENABLED` | RBAC middleware | RBAC disabled; all authenticated requests pass through |
| `RBAC_SUPERADMIN` | RBAC middleware | No superadmins; all users subject to policy |
| `RBAC_MATCH_MODE` | RBAC middleware | Defaults to `exact`; also accepts `glob`, `hierarchy` |
| `SAML_IDP_METADATA_URL` | SAML SP | SAML disabled; `/saml/*` routes not registered |
| `SAML_SP_ENTITY_ID` | SAML SP | Required when SAML is enabled (e.g. `https://app.example.com`) |
| `SAML_SP_ACS_URL` | SAML SP | Required when SAML is enabled (e.g. `https://app.example.com/saml/acs`) |
| `SAML_REDIRECT_URL` | SAML SP | Default URL to redirect after login; can be overridden per-request |
| `SAML_SP_KEY` | SAML SP | PEM RSA private key for signing requests; auto-generated if empty |
| `SAML_SP_CERT` | SAML SP | PEM certificate matching `SAML_SP_KEY`; auto-generated if empty |

## Endpoints

### Public

| Method | Path | Description |
|---|---|---|
| `POST` | `/auth` | Exchange any credential for an internally-issued JWT |
| `POST` | `/token` | Validate a JWT and return the resolved identity + expiry |
| `GET` | `/saml/metadata` | SP metadata XML (for IdP configuration); only when `SAML_IDP_METADATA_URL` is set |
| `GET` | `/saml/login` | Initiate SP-initiated SSO; redirects to IdP (`?redirect_uri=` optional) |
| `POST` | `/saml/acs` | Assertion Consumer Service; validates SAMLResponse, issues JWT, redirects |

### Protected (authentication required)

| Method | Path | Description |
|---|---|---|
| `GET` | `/me` | Returns the resolved `Identity`; includes `roles` and `is_super_admin` when `RBAC_ENABLED=true` |
| `POST` | `/api-keys` | Create a new API key |
| `GET` | `/api-keys` | List all API keys for the current identity |
| `DELETE` | `/api-keys/:id` | Revoke an API key |
| `POST` | `/sessions` | Create a new session token |
| `GET` | `/sessions` | List all sessions for the current identity |
| `DELETE` | `/sessions/:id` | Revoke a session |

### RBAC management (requires `RBAC_ENABLED=true`; superadmin or policy-permitted)

| Method | Path | Description |
|---|---|---|
| `POST` | `/rbac/check` | Check if a subject can perform an action on a resource in a domain |
| `POST` | `/rbac/roles` | Assign a role to a user in a domain |
| `DELETE` | `/rbac/roles` | Remove a role from a user in a domain |
| `POST` | `/rbac/permissions` | Add a permission to a role in a domain |
| `DELETE` | `/rbac/permissions` | Remove a permission from a role in a domain |
| `GET` | `/rbac/users/:id/roles` | List roles for a user in a domain (`?domain=`) |
| `GET` | `/rbac/roles/:role/permissions` | List permissions for a role in a domain (`?domain=`) |
| `POST` | `/rbac/resources` | Register a child→parent resource link (`hierarchy` mode only) |
| `DELETE` | `/rbac/resources` | Remove a child→parent resource link (`hierarchy` mode only) |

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

## RBAC / Authorization

RBAC is opt-in and layered on top of authentication. When `RBAC_ENABLED=true`, every request through the protected group is checked against a Casbin policy after the identity is resolved.

### Model

Uses **domain-scoped RBAC**: roles are tied to a tenant/group, so the same user can have different roles in different organizations.

```
enforcer.Enforce(identity.PrimaryIdentifier, identity.IdentifierGroupName, path, method)
```

- **sub** — `Identity.PrimaryIdentifier` (the authenticated user)
- **dom** — `Identity.IdentifierGroupName` (the tenant); empty identities default to `"global"`
- **obj** — the resource being accessed (request URL path, or any custom resource ID)
- **act** — HTTP method (`GET`, `POST`, `DELETE`); use `*` in policy to match any

Policies are stored in the `casbin_rule` table (auto-created by the gorm-adapter).

### Match modes (`RBAC_MATCH_MODE`)

Three modes control how the **resource** field is matched. Switch between them without changing any policy data — only the model changes at startup.

| Mode | Env value | Resource matching | Best for |
|---|---|---|---|
| **Exact** | `exact` (default) | `resource == policy_resource` or policy uses `"*"` | Flat API routes |
| **Glob** | `glob` | `keyMatch(resource, policy_resource)` — glob wildcards in policy | Path-prefix trees, folder structures |
| **Hierarchy** | `hierarchy` | Exact match OR child inherits from parent via `g2` graph | Object graphs, org charts, ticket trees |

#### Exact (default)

```bash
RBAC_MATCH_MODE=exact   # or omit entirely
```

Policy rows use literal resource strings. Use `"*"` to match everything:

```json
{"role":"admin","domain":"acme","resource":"*","action":"*"}
```

#### Glob

```bash
RBAC_MATCH_MODE=glob
```

Policy resources can contain glob wildcards. One policy covers an entire subtree:

```json
{"role":"pm","domain":"acme","resource":"/projects/acme/*","action":"*"}
```

Matches `/projects/acme/milestones`, `/projects/acme/tasks/42`, etc.

#### Hierarchy

```bash
RBAC_MATCH_MODE=hierarchy
```

Resources form an explicit tree seeded via `POST /rbac/resources`. Grant a permission on a parent node and it cascades to all registered children:

```bash
# Build the resource tree
curl -X POST /rbac/resources -d '{"child":"/projects/acme/milestones","parent":"/projects/acme"}'
curl -X POST /rbac/resources -d '{"child":"/projects/acme/milestones/v1/tasks","parent":"/projects/acme/milestones"}'
curl -X POST /rbac/resources -d '{"child":"/projects/acme/milestones/v1/tasks/42","parent":"/projects/acme/milestones/v1/tasks"}'

# Grant access to the root — covers the whole subtree
curl -X POST /rbac/permissions -d '{"role":"viewer","domain":"acme","resource":"/projects/acme","action":"GET"}'
```

A `viewer` accessing `/projects/acme/milestones/v1/tasks/42` is allowed because Casbin walks the `g2` chain upward and finds the matching policy at `/projects/acme`.

### Checking access from an external service

`POST /rbac/check` lets any authenticated backend ask whether a subject can perform an action on a resource, without running Casbin itself.

```bash
# Does bob have GET access to /projects/acme in domain acme?
curl -X POST http://localhost:8080/rbac/check \
  -H "Authorization: Bearer <service-token>" \
  -H "Content-Type: application/json" \
  -d '{"subject":"bob","domain":"acme","resource":"/projects/acme","action":"GET"}'
```

```json
{"allowed": true}
```

The calling service authenticates with its own credential and needs a policy permitting it to call `/rbac/check` (or must be a superadmin).

### GET /me with RBAC

When `RBAC_ENABLED=true`, `/me` includes the caller's roles and superadmin status:

```json
{
  "id": 1,
  "primary_identifier": "bob",
  "identifier_group_name": "acme",
  "user_type": "user",
  "roles": ["editor", "viewer"]
}
```

Superadmins receive `"is_super_admin": true` instead of a roles list.

### Superadmins

`RBAC_SUPERADMIN` is a comma-separated list of `PrimaryIdentifier` values that bypass all policy checks. Use this to bootstrap the system before any policies exist.

```bash
RBAC_SUPERADMIN=alice,bob
```

### Bootstrap

On a fresh deployment the policy table is empty — all requests are denied. Seed it via a superadmin:

```bash
ENABLED_PROVIDERS=basic,jwt JWT_SECRET=secret \
RBAC_ENABLED=true RBAC_SUPERADMIN=alice \
go run main.go

# Grant role "editor" the ability to GET /me in domain "acme"
curl -X POST http://localhost:8080/rbac/permissions \
  -H "Authorization: Basic $(echo -n 'alice:password' | base64)" \
  -H "Content-Type: application/json" \
  -d '{"role":"editor","domain":"acme","resource":"/me","action":"GET"}'

# Assign bob (whose IdentifierGroupName=acme) the editor role
curl -X POST http://localhost:8080/rbac/roles \
  -H "Authorization: Basic $(echo -n 'alice:password' | base64)" \
  -H "Content-Type: application/json" \
  -d '{"user":"bob","role":"editor","domain":"acme"}'
```

Bob can now `GET /me`. Any path/method not covered by a policy returns `403 Forbidden`.

Use `*` as the resource or action wildcard to grant broad access:

```json
{"role":"admin","domain":"acme","resource":"*","action":"*"}
```

## SAML 2.0

SAML support is activated when `SAML_IDP_METADATA_URL` is set. Unlike header-based providers, SAML is a **browser redirect flow** — the user is sent to the IdP, authenticates there, and the IdP posts an assertion back to the ACS endpoint.

### Setup

1. **Configure the SP** — set the required env vars:

   ```bash
   SAML_IDP_METADATA_URL=https://your-idp.example.com/metadata
   SAML_SP_ENTITY_ID=https://app.example.com
   SAML_SP_ACS_URL=https://app.example.com/saml/acs
   SAML_REDIRECT_URL=https://app.example.com/dashboard
   ```

2. **Register the SP with your IdP** — fetch the SP metadata and import it:

   ```bash
   curl http://localhost:8080/saml/metadata
   ```

   Provide the metadata XML to your IdP (Okta, Azure AD, Auth0, etc.) to establish the trust relationship.

3. **Provide stable key/cert for production** — without `SAML_SP_KEY`/`SAML_SP_CERT`, an ephemeral key pair is generated at startup, requiring IdP reconfiguration on every restart:

   ```bash
   SAML_SP_KEY="$(cat sp.key)"
   SAML_SP_CERT="$(cat sp.crt)"
   ```

### Login flow

```
Browser → GET /saml/login?redirect_uri=https://app.example.com/dashboard
        → 302 redirect to IdP SSO URL with AuthnRequest
        → User authenticates at IdP
        → IdP POST /saml/acs with SAMLResponse
        → identify validates assertion, issues JWT
        → 302 redirect to https://app.example.com/dashboard?token=<jwt>
```

The resulting JWT is a standard internal token compatible with all other protected endpoints.

### Identity mapping

On first login, `identify` creates an `Identity` and a `ProviderLink` keyed by the assertion's `NameID` (stable across renames). The `PrimaryIdentifier` is set to the user's email attribute (from `email`, `mail`, or common SAML attribute OIDs) if available, otherwise the `NameID`.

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

### Client SDKs

Official SDKs are available for JavaScript/TypeScript and Python — see [**identify-sdk**](https://github.com/1909-pramod/identify-sdk/blob/main/README.md) for installation and usage.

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
├── Dockerfile            # Multi-stage build (CGO + alpine runtime)
├── docker-compose.yml    # SQLite default; --profile postgres for Postgres
├── auth/
│   ├── provider.go           # Provider interface, ErrSkip, ErrDisabled
│   ├── registry.go           # Registry: Register, Ready, ResolveFromHeader
│   └── providers/
│       ├── basic.go          # Basic auth (bcrypt)
│       ├── jwt.go            # Internal HMAC-SHA256 JWT (jti + sub resolution)
│       ├── apikey.go         # API key provider (X-Api-Key header)
│       ├── session.go        # Session token provider
│       ├── github.go         # GitHub OAuth provider (GitHub API validation)
│       └── oidc/
│           ├── oidc.go       # Generic OIDC/OAuth2 provider (JWKS validation)
│           ├── google.go     # Google OIDC convenience constructor
│           ├── azure.go      # Azure AD OIDC convenience constructor
│           └── okta.go       # Okta OIDC convenience constructor
├── config/
│   └── config.go             # All env var loading (single source of truth)
├── database/
│   └── db.go                 # GORM + SQLite/Postgres connection
├── handlers/
│   ├── token.go              # POST /auth, POST /token
│   ├── apikey.go             # API key CRUD
│   ├── session.go            # Session CRUD
│   └── rbac.go               # RBAC role/permission management
├── middleware/
│   ├── auth.go               # AuthMiddleware — resolves identity (401 on failure)
│   └── authz.go              # AuthzMiddleware — Casbin RBAC check (403 on denial)
├── models/
│   ├── identity.go           # Identity model
│   ├── credential.go         # Credential model (basic, jwt, apikey, session)
│   └── provider_link.go      # ProviderLink model (external sub → Identity)
├── rbac/
│   └── enforcer.go           # Casbin enforcer init (domain RBAC model + gorm-adapter)
├── saml/
│   └── handler.go            # SAML SP: Metadata, InitiateLogin, ACS, JWT issuance
└── main.go
```

