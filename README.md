# Go Gin + GORM Authenticator

A minimal authentication identity resolver supporting multiple credential types
using a single credential table.

## Features

- Unified identity model
- Multiple credential types (JWT, API key, session, basic)
- Gin middleware injection
- SQLite default DB for easy testing

## Run

```bash
go mod tidy
go run main.go
```

Server starts at http://localhost:8080

## Test

Send header:

Authorization: ApiKey my-secret-key

## Extend

- Add Redis cache
- Add RBAC roles
- Add token issuing endpoints
- Add org tenancy