# Security policy

## Reporting a vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use GitHub's private [Security Advisory](../../security/advisories/new) feature,
or email the maintainers directly. Include:

- A description of the vulnerability and its impact
- Steps to reproduce or a proof-of-concept
- Affected versions (if known)
- Any suggested mitigations

You can expect an acknowledgement within 48 hours and a status update within 7 days.

## Supported versions

Only the latest release on the `main` branch receives security fixes.

## Scope

This project handles authentication credentials (passwords, tokens, SAML
assertions). Vulnerabilities in the following areas are treated as critical:

- Token forgery or bypass of signature verification
- Credential leakage via logs, error responses, or API responses
- Authentication bypass (accessing protected routes without a valid identity)
- RBAC bypass (accessing resources beyond granted permissions)
- Injection vulnerabilities in SAML/OIDC assertion parsing
