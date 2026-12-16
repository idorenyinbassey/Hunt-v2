#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/url.sh"

pass=0; fail=0
check_host() {
  local input="$1" expected="$2" got
  if got="$(hunt_url_host "$input" 2>/dev/null)" && [ "$got" = "$expected" ]; then
    echo "PASS: $input -> $expected"; pass=$((pass+1))
  else
    echo "FAIL: $input (expected $expected, got ${got:-rejected})"; fail=$((fail+1))
  fi
}
reject_host() {
  local input="$1"
  if hunt_url_host "$input" >/dev/null 2>&1; then
    echo "FAIL: accepted invalid host/URL: $input"; fail=$((fail+1))
  else
    echo "PASS: rejected invalid host/URL: $input"; pass=$((pass+1))
  fi
}
check_http() {
  local input="$1"
  if hunt_url_require_http "$input" >/dev/null 2>&1; then
    echo "PASS: valid HTTP(S) URL: $input"; pass=$((pass+1))
  else
    echo "FAIL: rejected HTTP(S) URL: $input"; fail=$((fail+1))
  fi
}

check_host "https://App.Example.com:8443/path?q=1" "app.example.com"
check_host "example.com." "example.com"
check_host "127.0.0.1:8080" "127.0.0.1"
check_http "https://app.example.com/login"
reject_host "https://example.com@evil.invalid/"
reject_host "https://example.com:bad/"
reject_host "ftp://example.com/"
reject_host "https://bad host.example/"

echo
echo "URL tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
