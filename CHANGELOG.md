# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- GitHub Actions CI workflow with race-detector tests and `govulncheck`
- Dependabot configuration for automated Go module and Actions updates
- GitHub PR template and issue templates
- JWT secret length warning at startup (< 32 bytes logs a warning)

## [0.1.0] - 2026-03-21

### Added
- Pluggable provider system with `Provider` interface and `Registry`
- Basic auth provider (bcrypt)
- API key provider (`X-Api-Key` header)
- Session token provider (`Authorization: Session <token>`)
- Internal JWT issuance and validation (`POST /auth`, `POST /token`) with `jti` tracking for revocation
- Google OIDC provider
- Azure AD OIDC provider
- Okta OIDC provider
- GitHub OAuth provider
- SAML 2.0 SP-initiated SSO
- Domain RBAC via Casbin (`RBAC_ENABLED`)
- Unified `Identity` model with `ProviderLink` table for multi-provider accounts
- SQLite and Postgres support via `DB_DRIVER` / `DATABASE_URL`
