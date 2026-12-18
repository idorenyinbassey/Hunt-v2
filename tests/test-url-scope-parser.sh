#!/usr/bin/env bash
# Strict URL parsing must reject user-info tricks before a scope decision.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/config"
printf '%s\n' "example.com" > "$TMP/config/scope.txt"
export HUNT_ROOT="$TMP"
export HUNT_SCOPE_FILE="$TMP/config/scope.txt"
source "$ROOT/core/common.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/scope.sh"

host="$(hunt_url_host "https://example.com:8443/path?q=1")"
[ "$host" = "example.com" ] || { echo "FAIL: valid URL host normalized incorrectly: $host"; exit 1; }
hunt_scope_check "$host" >/dev/null 2>&1 || { echo "FAIL: valid in-scope host rejected"; exit 1; }

host="$(hunt_url_host "HTTPS://EXAMPLE.COM./search?q=test")"
[ "$host" = "example.com" ] || { echo "FAIL: hostname normalization failed: $host"; exit 1; }

host="$(hunt_url_host "https://example.com/search?q=one#section")"
[ "$host" = "example.com" ] || { echo "FAIL: valid query URL with fragment rejected"; exit 1; }

auth_host="$(hunt_url_auth_host "https://example.com:443/login")"
[ "$auth_host" = "example.com" ] || { echo "FAIL: valid authenticated HTTPS host rejected"; exit 1; }
for bad in \
  "http://example.com/login" \
  "https://example.com:8443/login" \
  "https://user:pass@example.com/login" \
  "https://example.com:bad/login" \
  "https://example.com/#fragment" \
  "https://example.com../login" \
  "https://[2001:db8::1]/"; do
  if hunt_url_auth_host "$bad" >/dev/null 2>&1; then
    echo "FAIL: authenticated URL parser accepted unsafe URL: $bad"
    exit 1
  fi
done

for bad in \
  "https://example.com:443@outside.invalid/path" \
  "https://user:pass@example.com/" \
  "ftp://example.com/file" \
  "https:///missing-host" \
  "https://example.com:bad/" \
  "https://example.com:/" \
  "https://bad_host.example.com/" \
  "https://-bad.example.com/" \
  "https://example.com../" \
  " https://example.com/" \
  $'https://example.com/\tpath' \
  $'\nhttps://example.com/' \
  "https://[2001:db8::1]/"; do
  if hunt_url_host "$bad" >/dev/null 2>&1; then
    echo "FAIL: accepted invalid or user-info URL: $bad"
    exit 1
  fi
done

echo "PASS: strict URL parser rejects user-info, malformed ports and non-http schemes"
