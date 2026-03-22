# syntax=docker/dockerfile:1

# ── Build stage ──────────────────────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

# gcc + musl-dev are required because mattn/go-sqlite3 uses CGO.
RUN apk add --no-cache gcc musl-dev

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=1 GOOS=linux go build -p 2 -ldflags="-s -w" -o identify .

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM alpine:latest

# ca-certificates — needed for outbound TLS (OIDC JWKS fetches, GitHub API).
# sqlite-libs — shared library required by the mattn/go-sqlite3 CGO driver.
RUN apk add --no-cache ca-certificates sqlite-libs

WORKDIR /app

COPY --from=builder /app/identify .

# Data directory for the SQLite file when DB_DRIVER=sqlite.
RUN mkdir -p /data

EXPOSE 8080

CMD ["./identify"]
