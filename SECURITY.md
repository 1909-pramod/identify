# Security policy

## Supported versions

Only the latest release on `main` receives security fixes. If you are running an older version, please upgrade before reporting.

| Version | Supported |
|---------|-----------|
| latest (`main`) | yes |
| older releases | no |

---

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.** Doing so discloses the vulnerability before a fix is available.

Instead, report privately via one of these channels:

- **GitHub private vulnerability reporting** — use the [Security tab](../../security/advisories/new) on the repository (recommended).
- **Email** — send details to the maintainer directly. Check the GitHub profile for a contact address.

### What to include

The more detail you provide, the faster we can triage and fix the issue:

- A description of the vulnerability and its potential impact.
- The component or file affected (e.g. `auth/providers/jwt.go`, `middleware/auth.go`).
- Steps to reproduce or a proof-of-concept (a failing test or `curl` invocation is ideal).
- Any proposed fix or mitigation, if you have one.
- Your preferred disclosure timeline.

### What happens next

1. We will acknowledge receipt within **72 hours**.
2. We will confirm whether the report is accepted and provide an expected timeline for a fix.
3. We will develop and test a fix on a private branch.
4. A patched release will be published. The commit will reference the CVE or GitHub advisory once assigned.
5. We will coordinate public disclosure with you. Default embargo is **90 days** from acknowledgement, or sooner if a fix ships.

We do not currently offer a bug bounty programme, but we will credit reporters in the release notes unless you prefer to remain anonymous.

---

## Security model and threat surface

Understanding how identify works helps scope what counts as a vulnerability.

### Trust boundary

identify sits between untrusted clients and your backend. It validates credentials and injects a verified `Identity` into the Gin context. The backend trusts that identity unconditionally — **identify must not allow a client to impersonate an identity it does not own.**

### What we consider a vulnerability

- **Authentication bypass** — a client obtaining a valid `Identity` without presenting a valid credential.
- **Token forgery** — crafting a JWT or session token that passes validation without the correct secret or JWKS signature.
- **Privilege escalation** — accessing another user's API keys, sessions, or identity record.
- **RBAC bypass** — circumventing a Casbin policy check when `RBAC_ENABLED=true`.
- **Credential exposure** — bcrypt hashes, JWT secrets, or API keys leaking through API responses, logs, or error messages.
- **Injection** — SQL injection, header injection, or XML injection (e.g. via SAML input).
- **SSRF** — the OIDC JWKS fetch or SAML metadata fetch being redirected to internal network addresses.
- **Dependency vulnerabilities** — a CVE in a direct dependency that is exploitable through identify's usage of that library.

### What we do not consider a vulnerability

- **Misconfiguration by the operator** — e.g. `JWT_SECRET=secret`, weak passwords, or exposing the internal `/internal/users` endpoint without network-level controls. The README documents safe configuration practices.
- **Denial of service via legitimate load** — identify makes no latency or throughput guarantees.
- **Missing features** — rate limiting, account lockout, and MFA are not implemented; their absence is not a vulnerability.

### Key security properties

| Property | Implementation |
|---|---|
| Password storage | bcrypt via `golang.org/x/crypto/bcrypt` at default cost |
| JWT signing | HMAC-SHA256 (`JWT_SECRET`); RS256 tokens are validated against the issuer's JWKS |
| JWT revocation | `jti`-tracked JWTs are stored in the `credentials` table; delete the row to revoke |
| OIDC validation | JWKS fetched from the issuer's discovery document; signature + `iss`/`aud` claims verified |
| SAML assertions | Validated via `github.com/crewjam/saml`; signatures checked against IdP metadata |
| API keys / sessions | Opaque random UUIDs; stored plaintext in DB — protect the database accordingly |
| RBAC | Casbin domain model; superadmins bypass policy checks entirely |

### Sensitive environment variables

The following env vars are secret and must be protected at the infrastructure level:

- `JWT_SECRET` — compromise allows arbitrary JWT forgery
- `INTERNAL_API_SECRET` — compromise allows creating arbitrary identities
- `RBAC_SUPERADMIN` — identities listed here bypass all access controls
- `DATABASE_URL` — direct database access exposes all credentials and identities

---

## Dependency updates

We use `go mod tidy` and periodically audit dependencies with `govulncheck`. If you discover a vulnerable transitive dependency, please report it so we can update and re-vendor.

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```
