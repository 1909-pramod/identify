#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ENV_FILE=".env"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "error: $ENV_FILE not found — copy .env.example to .env and fill in values" >&2
  exit 1
fi

# Export every non-comment, non-blank line from .env into the current shell.
set -a
# shellcheck source=.env
source "$ENV_FILE"
set +a

echo "==> Starting identify (DB_DRIVER=${DB_DRIVER:-sqlite}, GIN_MODE=${GIN_MODE:-debug})"
exec go run main.go
