#!/usr/bin/env bash
# =============================================================================
# run.sh - Run any .kql file against Microsoft 365 Defender Advanced Hunting
#          from the terminal, and print the results.
#
# USAGE:
#   ./run.sh queries/01_vscode_usage.kql
#   ./run.sh queries/06_device_user_specific_search.kql --search "DESKTOP-AB12"
#   ./run.sh queries/07_comprehensive_report.kql --out report.json
#
# PREREQUISITES (one-time):
#   1. Register an Azure AD app with the Microsoft Threat Protection API
#      permission:  "AdvancedHunting.Read.All"  (Application permission),
#      then grant admin consent.
#   2. Export these env vars (or put them in a .env file next to this script):
#         export TENANT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
#         export CLIENT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
#         export CLIENT_SECRET="your-app-secret"
#   3. Tools required: curl, jq.
#
# Docs: https://learn.microsoft.com/defender-xdr/api-advanced-hunting
# =============================================================================
set -euo pipefail

# ---- Load .env if present ---------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SCRIPT_DIR/.env" ] && set -a && . "$SCRIPT_DIR/.env" && set +a

# ---- Args -------------------------------------------------------------------
QUERY_FILE="${1:-}"
SEARCH_VALUE=""
OUT_FILE=""
shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --search) SEARCH_VALUE="$2"; shift 2;;
    --out)    OUT_FILE="$2";     shift 2;;
    *) echo "Unknown arg: $1" >&2; exit 1;;
  esac
done

if [ -z "$QUERY_FILE" ] || [ ! -f "$QUERY_FILE" ]; then
  echo "Usage: $0 <query.kql> [--search <DeviceId|DeviceName|UserName>] [--out file.json]" >&2
  exit 1
fi
: "${TENANT_ID:?set TENANT_ID}"; : "${CLIENT_ID:?set CLIENT_ID}"; : "${CLIENT_SECRET:?set CLIENT_SECRET}"

# ---- Read the query; optionally inject the --search value -------------------
QUERY="$(cat "$QUERY_FILE")"
if [ -n "$SEARCH_VALUE" ]; then
  # Replace the placeholder SearchValue in query 06 with the supplied value.
  QUERY="$(printf '%s' "$QUERY" | sed -E "s/let SearchValue = \"[^\"]*\";/let SearchValue = \"${SEARCH_VALUE}\";/")"
fi

# ---- Get an OAuth2 token (client credentials) -------------------------------
echo ">> Authenticating to tenant $TENANT_ID ..." >&2
TOKEN="$(curl -s -X POST "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "scope=https://api.security.microsoft.com/.default" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=client_credentials" | jq -r '.access_token')"

if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
  echo "!! Failed to obtain access token. Check app registration / secret." >&2
  exit 2
fi

# ---- Run the hunting query --------------------------------------------------
echo ">> Running: $QUERY_FILE" >&2
BODY="$(jq -n --arg q "$QUERY" '{Query: $q}')"
RESP="$(curl -s -X POST "https://api.security.microsoft.com/api/advancedhunting/run" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$BODY")"

# ---- Output -----------------------------------------------------------------
if [ -n "$OUT_FILE" ]; then
  printf '%s' "$RESP" | jq '.Results' > "$OUT_FILE"
  echo ">> Wrote $(printf '%s' "$RESP" | jq '.Results | length') rows to $OUT_FILE" >&2
else
  # Pretty table if results exist, else show the raw error.
  if printf '%s' "$RESP" | jq -e '.Results' >/dev/null 2>&1; then
    printf '%s' "$RESP" | jq -r '.Results'
  else
    echo "!! API error:" >&2
    printf '%s\n' "$RESP" | jq . >&2
    exit 3
  fi
fi
