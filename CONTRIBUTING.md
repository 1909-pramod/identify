# Contributing to identify

Thank you for your interest in contributing. This document covers how to run
the project locally, coding conventions, and the pull request process.

## Getting started

```bash
git clone https://github.com/your-org/identify.git
cd identify
go mod tidy
make install-hooks                                          # install pre-commit checks (once)
ENABLED_PROVIDERS=basic,jwt JWT_SECRET=dev-secret go run main.go
```

Requires **Go 1.22+**.

## Local pre-commit checks

Run once after cloning to install the Git hook:

```bash
make install-hooks
```

This points Git at `.githooks/pre-commit`, which runs on every `git commit`:

| Check | Command |
|---|---|
| Formatting | `gofmt -l .` |
| Static analysis | `go vet ./...` |
| Tests | `go test -count=1 ./...` |

To run the checks manually without committing:

```bash
.githooks/pre-commit
```

## Running tests

```bash
make test              # race detector + all packages
go test ./...          # quick run without race detector
go vet ./...           # static analysis only
```

## Linting

Install [golangci-lint](https://golangci-lint.run/usage/install/) and run:

```bash
golangci-lint run ./...
```

The project uses the linter config in `.golangci.yml`.

## Pull request checklist

- [ ] `go test -race ./...` passes
- [ ] `gofmt -l .` produces no output
- [ ] `golangci-lint run ./...` produces no new warnings
- [ ] New env vars are added to the table in `README.md` and documented in `config/config.go`
- [ ] New endpoints are added to the endpoint tables in `README.md`
- [ ] Sensitive values (tokens, passwords, keys) are not logged anywhere

## Coding conventions

- Follow standard Go style. `gofmt` is non-negotiable.
- All exported symbols need a godoc comment.
- Error messages returned to HTTP clients must be generic — never expose internal
  details (stack traces, DB errors, user-specific messages).
- New auth providers implement `auth.Provider` and are registered in `main.go`.
  No other files need to change — see `auth/providers/basic.go` as a reference.
- All env var loading lives exclusively in `config/config.go`. No `os.Getenv`
  calls outside that file.

## Security issues

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report them privately — see [SECURITY.md](SECURITY.md).
