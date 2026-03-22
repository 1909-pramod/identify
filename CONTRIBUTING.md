# Contributing to identify

Thanks for your interest in contributing. This document covers everything you need to get from zero to a merged pull request.

## Table of contents

- [Ways to contribute](#ways-to-contribute)
- [Development setup](#development-setup)
- [Project layout](#project-layout)
- [Running tests](#running-tests)
- [Adding a new auth provider](#adding-a-new-auth-provider)
- [Adding a new endpoint](#adding-a-new-endpoint)
- [Code style](#code-style)
- [Submitting a pull request](#submitting-a-pull-request)
- [Reporting bugs](#reporting-bugs)

---

## Ways to contribute

- **Bug reports** — open an issue with a minimal reproduction.
- **New providers** — GitHub Actions, Cognito, Ping Identity, LDAP, etc. Providers are the primary extension point and are a great first contribution.
- **Documentation** — improve the README, add examples, fix typos.
- **Tests** — increase coverage, add edge-case integration tests.
- **Performance** — profiling, query optimisation, benchmarks.

---

## Development setup

**Prerequisites:** Go 1.22+, Git. No database setup required — tests use an in-memory SQLite.

```bash
git clone https://github.com/your-org/identify
cd identify
go mod tidy
go build ./...   # verify everything compiles
go test ./...    # run the full test suite
```

Run the server locally:

```bash
ENABLED_PROVIDERS=basic,jwt JWT_SECRET=dev-secret go run main.go
```

Or with Docker / Podman (zero local dependencies beyond the container runtime):

```bash
docker compose up      # or: podman compose up
```

---

## Project layout

```
identify/
├── auth/
│   ├── provider.go       ← Provider interface — start here when adding a provider
│   ├── registry.go       ← Dispatches incoming headers to providers
│   └── providers/        ← One file per provider
├── config/config.go      ← All env var loading — add new vars here
├── handlers/             ← HTTP handlers — one file per resource
├── middleware/           ← Gin middleware (auth, authz)
├── models/               ← GORM models (Identity, Credential, ProviderLink)
├── rbac/                 ← Casbin enforcer setup
├── saml/                 ← SAML SP handler
└── main.go               ← Wiring: DB, registry, routes
```

New providers only require a file in `auth/providers/` and a one-line addition in `main.go`. No other files need to change.

---

## Running tests

```bash
go test ./...                  # all packages
go test ./auth/providers/...   # providers only
go test ./integration/...      # integration tests (spins up a real server)
go test -race ./...            # with race detector (recommended before submitting)
go test -cover ./...           # coverage report
```

Integration tests start a real HTTP server against an in-memory SQLite — no external services needed.

---

## Adding a new auth provider

The `Provider` interface in `auth/provider.go` is the only contract to implement:

```go
type Provider interface {
    Name()    string                                                     // used in ENABLED_PROVIDERS
    Init(ctx context.Context) error                                      // nil=active, ErrDisabled=skip, error=fatal
    Prefix()  string                                                     // e.g. "Bearer ", "ApiKey "
    Resolve(ctx context.Context, value string) (*models.Identity, error) // validate + return identity
}
```

**Step-by-step:**

1. **Create `auth/providers/<name>.go`** implementing the interface.
   - Return `auth.ErrDisabled` from `Init` when required config is absent — the provider silently self-disables instead of crashing.
   - Return `auth.ErrSkip` from `Resolve` when the credential isn't for your provider (e.g. wrong issuer, wrong algorithm).

2. **Add config fields** (if needed) in `config/config.go`. Keep all `os.Getenv` calls inside this package.

3. **Register in `main.go`** — append to the `providerList` slice. Nothing else changes.

4. **Write tests** — create `auth/providers/<name>_test.go`. See `basic_test.go` or `github_test.go` for examples. Cover: happy path, wrong credential, missing config (`ErrDisabled`), and any `ErrSkip` cases.

5. **Update the README** — add a row to the Environment variables table and a section under Authentication schemes.

**Skeleton:**

```go
package providers

import (
    "context"
    "identify/auth"
    "identify/models"
    "gorm.io/gorm"
)

type MyProvider struct {
    db     *gorm.DB
    secret string
}

func NewMyProvider(db *gorm.DB, secret string) *MyProvider {
    return &MyProvider{db: db, secret: secret}
}

func (p *MyProvider) Name() string { return "myprovider" }

func (p *MyProvider) Init(_ context.Context) error {
    if p.secret == "" {
        return auth.ErrDisabled
    }
    return nil
}

func (p *MyProvider) Prefix() string { return "MyScheme " }

func (p *MyProvider) Resolve(ctx context.Context, value string) (*models.Identity, error) {
    // validate value, look up or create Identity
    // return auth.ErrSkip if the credential is not meant for this provider
}
```

### OIDC providers

For standard OIDC issuers, wrap the generic `OIDCProvider` in `auth/providers/oidc/` — see `google.go`, `azure.go`, and `okta.go` for examples. This takes ~10 lines and gives you JWKS validation, identity auto-creation, and `ProviderLink` management for free.

### Credential-backed providers

API keys and sessions store opaque tokens in the `credentials` table via the existing `Credential` model. No schema migration is needed — use `type = "your-type"` as a discriminator.

---

## Adding a new endpoint

Protected routes go in the `protected` group in `main.go`:

```go
protected.GET("/resource", func(c *gin.Context) {
    identity := c.MustGet("identity").(*models.Identity)
    // ...
})
```

Public routes go directly on `r` before the protected group.

For anything beyond a trivial handler, create a dedicated file in `handlers/` with a handler struct, a constructor, and a test file alongside it — follow the pattern in `handlers/apikey.go`.

---

## Code style

- `go vet ./...` and `go build ./...` must pass — CI will reject failures.
- Standard `gofmt` formatting is expected.
- Keep all `os.Getenv` calls inside `config/config.go`.
- Prefer typed sentinel errors (`auth.ErrSkip`, `auth.ErrDisabled`) over string comparison.
- No global mutable state outside the `database.DB` singleton.

---

## Submitting a pull request

1. Fork the repo and create a branch: `git checkout -b feat/my-provider`.
2. Make your changes and add or update tests.
3. Ensure `go test -race ./...` passes locally.
4. Open a PR against `main`. Describe what the change does and why.
5. For new providers, include a short example of the env vars required to activate it.

PRs that add new providers without tests will be asked to add them before merge.

---

## Reporting bugs

Open a GitHub issue and include:

- identify version or commit SHA
- Go version (`go version`)
- Which providers are enabled (`ENABLED_PROVIDERS`)
- Steps to reproduce
- Expected vs actual behaviour

For security vulnerabilities, **do not open a public issue** — see [SECURITY.md](SECURITY.md).
