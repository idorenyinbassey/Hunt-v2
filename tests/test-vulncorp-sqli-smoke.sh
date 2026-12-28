#!/usr/bin/env bash
# Opt-in integration smoke test for the intentionally vulnerable HUNT lab.
set -Eeuo pipefail
BASE_URL="${VULNCORP_BASE_URL:-https://vulncorp-helpdesk.wasmer.app}"
LOGIN_URL="${BASE_URL%/}/index.php"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
HTML="$TMP/login.html"
LOG="$TMP/sqlmap.log"
curl --fail --silent --show-error --location "$LOGIN_URL" -o "$HTML"
grep -Eiq '<form[^>]*method=["'\'' ]?post' "$HTML" || { echo "Expected POST login form was not found."; exit 1; }
grep -Eiq 'name=["'\'']username["'\'']' "$HTML" || { echo "username field missing."; exit 1; }
grep -Eiq 'name=["'\'']password["'\'']' "$HTML" || { echo "password field missing."; exit 1; }
sqlmap -u "$LOGIN_URL" --data='username=hunt_smoke_user&password=hunt_smoke_pass&redirect=%2Fdashboard' \
  -p username,password --level=5 --risk=3 --technique=BEUSTQ --batch \
  --flush-session --output-dir="$TMP/output" 2>&1 | tee "$LOG"
grep -Eiq 'Parameter: (username|password).*is vulnerable|is vulnerable' "$LOG" || {
  echo "SQLmap did not confirm an injectable username/password parameter."
  exit 1
}
echo "VulnCorp POST SQLi smoke test passed."
