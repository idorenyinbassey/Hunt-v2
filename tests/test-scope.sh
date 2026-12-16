#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"

pass=0; fail=0
check() {
  local desc="$1" host="$2" expect="$3"  # expect: ok|reject
  if hunt_scope_check "$host" >/dev/null 2>&1; then
    result=ok
  else
    result=reject
  fi
  if [ "$result" = "$expect" ]; then
    echo "PASS: $desc"
    pass=$((pass+1))
  else
    echo "FAIL: $desc (expected $expect, got $result)"
    fail=$((fail+1))
  fi
}

# Use an isolated scope file for this test run so it doesn't depend on
# whatever the operator has put in the real config/scope.txt.
TMPSCOPE="$(mktemp)"
cat > "$TMPSCOPE" <<'EOF'
app.example.com
*.staging.example.com
EOF
HUNT_SCOPE_FILE="$TMPSCOPE"

check "exact authorized host"                      "app.example.com"            ok
check "unauthorized host"                           "unauthorized.invalid"       reject
check "unrelated domain"                             "outside-example.net"        reject
check "wildcard subdomain is authorized"             "api.staging.example.com"    ok
check "deeper wildcard subdomain is authorized"      "a.b.staging.example.com"    ok
check "wildcard base domain itself is NOT authorized" "staging.example.com"       reject
check "sibling domain that merely contains the base is NOT authorized" "notstaging.example.com" reject
check "userinfo URL cannot bypass hostname validation" "https://app.example.com@evil.invalid/" reject
check "malformed URL port is rejected" "https://app.example.com:bad/" reject
check "case-insensitive match"                       "APP.EXAMPLE.COM"            ok
check "scheme and path are stripped before matching" "https://app.example.com/x"  ok

rm -f "$TMPSCOPE"

echo
echo "scope tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
