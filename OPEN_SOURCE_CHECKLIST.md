# Open-source readiness checklist

Recommendations for publishing this repository as a production-quality
open-source Go authentication service.

---

## Required before publishing

### LICENSE
Add a `LICENSE` file. Without it the code is legally all-rights-reserved and
no one can legally use it. **MIT** is standard for infrastructure tooling:

```bash
curl -o LICENSE https://raw.githubusercontent.com/nicholasgasior/next-gen-license/master/mit
# Replace <year> and <author> placeholders
```

Apache 2.0 is also a good choice if you want explicit patent grants.

### Fix the pre-existing `go vet` warning
`scripts/apitest/main.go:78` has a redundant newline in a `fmt.Println` call
that fails `go vet`. Fix it before open-sourcing to avoid contributors
seeing a broken baseline.

---

## Go code quality

### Formatting
Run `gofmt` on every change. Add a CI step that fails if output is non-empty:
```bash
test -z "$(gofmt -l .)"
```

### Linting
Add `.golangci.yml` and run `golangci-lint run ./...` in CI.
Recommended linters for an auth service:
- `errcheck` — catches silently ignored errors
- `gosec` — security-focused checks (hardcoded credentials, weak randomness, etc.)
- `staticcheck` — broad correctness checks
- `exhaustive` — ensures switch statements cover all enum cases

### Dependency vulnerability scanning
Add `govulncheck` to CI. Auth libraries (JWT, SAML, OIDC) have known CVEs:
```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

### Go version floor
Pin a minimum Go version in `go.mod`:
```
go 1.22
```

---

## Testing

The codebase currently has no `_test.go` files. For an auth service this is
the highest-priority gap before open-sourcing.

**Minimum test surface:**

| Package | What to test |
|---|---|
| `auth/providers/basic.go` | Valid password, wrong password, missing credential |
| `auth/providers/jwt.go` | Valid token, expired token, wrong secret, RS256 skip |
| `auth/providers/apikey.go` | Valid key, revoked key, missing header |
| `middleware/auth.go` | 401 when no header, 200 when valid, identity injected |
| `middleware/authz.go` | 403 on denial, 200 on allow, superadmin bypass |
| `handlers/token.go` | JWT issued with correct claims, credential stored |

**Patterns to use:**
- `httptest.NewRecorder()` + `httptest.NewRequest()` for handler tests
- In-memory SQLite (`gorm.Open(sqlite.Open(":memory:"), ...)`) — no fixtures needed
- Table-driven tests (`[]struct{ name, input, want }`) for provider tests
- `go test -race ./...` in CI for data race detection

---

## Authentication-specific practices

### Never log sensitive data
The most common mistake in auth codebases. Audit every `log.Printf` / `log.Fatal`
call to ensure no token values, passwords, API keys, or SAML assertions are logged.
Error messages to HTTP clients are already generic in this codebase — keep it that way.

### JWT secret strength
Document in README that `JWT_SECRET` should be at least 32 random bytes:
```bash
openssl rand -hex 32
```
Consider adding a startup `log.Println("warning: JWT_SECRET is short")` if
`len(cfg.JWTSecret) < 32`.

### Rate limiting
`POST /auth` and `POST /saml/acs` are the primary brute-force targets.
Options:
1. Add `golang.org/x/time/rate` in-process limiter per source IP
2. Document that a reverse proxy (nginx, Caddy, AWS ALB) should enforce limits

### SAML key/cert file paths
`SAML_SP_KEY` and `SAML_SP_CERT` are loaded as raw PEM strings from env vars.
PEM content with newlines is error-prone in `.env` files, Docker, and Kubernetes
secrets. Add `SAML_SP_KEY_FILE` and `SAML_SP_CERT_FILE` variants that read from disk:
```go
if cfg.SAMLSPKeyFile != "" {
    cfg.SAMLSPKey = mustReadFile(cfg.SAMLSPKeyFile)
}
```

---

## Repository files

| File | Status | Notes |
|---|---|---|
| `LICENSE` | **Missing** | Required — add MIT or Apache 2.0 |
| `SECURITY.md` | Added | Private vulnerability reporting |
| `CONTRIBUTING.md` | Added | Local setup, test commands, PR checklist |
| `CHANGELOG.md` | Missing | Add when tagging first release |
| `.github/ISSUE_TEMPLATE/` | Missing | Bug report + feature request templates |
| `.github/PULL_REQUEST_TEMPLATE.md` | Missing | Checklist for contributors |
| `.github/dependabot.yml` | Missing | Automated Go module updates |
| `.golangci.yml` | Missing | Linter config |
| `.github/workflows/ci.yml` | Missing | CI: test, vet, lint, govulncheck |

---

## CI/CD (GitHub Actions)

Minimum workflow (`.github/workflows/ci.yml`):

```yaml
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.22'
      - run: go mod tidy && git diff --exit-code go.sum
      - run: test -z "$(gofmt -l .)"
      - run: go vet ./...
      - run: go test -race ./...
      - run: go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...
```

---

## Versioning

- Tag releases as `v0.1.0`, `v0.2.0`, etc. following [semver](https://semver.org/)
- Breaking changes (renamed env vars, changed response shapes, dropped endpoints)
  deserve a major version bump
- Maintain a `CHANGELOG.md` with sections: **Added**, **Changed**, **Fixed**, **Removed**

---

## Constant-time comparisons (note, not a bug)

The current API key and session lookups do a DB `WHERE value = ?` query.
This is acceptable — the timing of a DB index lookup is not meaningfully
attacker-controllable. Document this as an explicit decision so contributors
don't add `subtle.ConstantTimeCompare` unnecessarily.
