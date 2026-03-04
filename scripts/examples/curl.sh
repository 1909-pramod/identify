#!/usr/bin/env bash
# curl.sh — prints example curl commands for every identify endpoint.
#
# Adjust BASE_URL, USRNAME, and PASSWORD via environment variables,
# then copy-paste whichever commands you need.
#
# Usage:
#   ./examples/curl.sh
#   BASE_URL=http://myserver:8080 USRNAME=alice PASSWORD=secret ./examples/curl.sh

BASE_URL="${BASE_URL:-http://localhost:8080}"
USRNAME="${USRNAME:-testuser}"
PASSWORD="${PASSWORD:-testpass}"
B64=$(echo -n "$USRNAME:$PASSWORD" | base64)

hr() { echo; echo "─────────────────────────────────────────────────────"; }

hr
echo "## POST /token — Basic auth (exchange credentials for a JWT)"
echo
echo "curl -s -X POST $BASE_URL/token \\"
echo "  -H \"Authorization: Basic $B64\" \\"
echo "  | jq ."

hr
echo "## POST /token — Google OIDC (exchange a Google ID token for a JWT)"
echo
echo "# First obtain a Google ID token, e.g.:"
echo "#   GOOGLE_ID_TOKEN=\$(gcloud auth print-identity-token)"
echo
echo "curl -s -X POST $BASE_URL/token \\"
echo "  -H \"Authorization: Bearer \$GOOGLE_ID_TOKEN\" \\"
echo "  | jq ."

hr
echo "## POST /token — JWT exchange (trade an existing JWT for a new one)"
echo
echo "# First obtain a token:"
echo "#   TOKEN=\$(curl -s -X POST $BASE_URL/token -H \"Authorization: Basic $B64\" | jq -r .token)"
echo
echo "curl -s -X POST $BASE_URL/token \\"
echo "  -H \"Authorization: Bearer \$TOKEN\" \\"
echo "  | jq ."

hr
echo "## POST /token — no Authorization header  (expect 401)"
echo
echo "curl -s -X POST $BASE_URL/token \\"
echo "  | jq ."

hr
echo "## POST /token — wrong password  (expect 401)"
echo
echo "curl -s -X POST $BASE_URL/token \\"
echo "  -H \"Authorization: Basic \$(echo -n '$USRNAME:wrongpassword' | base64)\" \\"
echo "  | jq ."

hr
echo "## GET /me — resolve identity using a JWT"
echo
echo "curl -s $BASE_URL/me \\"
echo "  -H \"Authorization: Bearer \$TOKEN\" \\"
echo "  | jq ."

hr
echo "## GET /me — resolve identity using Basic auth directly"
echo
echo "curl -s $BASE_URL/me \\"
echo "  -H \"Authorization: Basic $B64\" \\"
echo "  | jq ."

hr
echo "## GET /me — no Authorization header  (expect 401)"
echo
echo "curl -s $BASE_URL/me \\"
echo "  | jq ."

hr
echo "## One-liner: Basic → JWT → GET /me"
echo
echo "TOKEN=\$(curl -s -X POST $BASE_URL/token \\"
echo "  -H \"Authorization: Basic $B64\" \\"
echo "  | jq -r .token) \\"
echo "&& curl -s $BASE_URL/me \\"
echo "  -H \"Authorization: Bearer \$TOKEN\" \\"
echo "  | jq ."
echo
