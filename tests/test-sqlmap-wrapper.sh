#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
LABEL="hunt-sqlmap-wrapper-test-$$"
TMP="$(mktemp -d)"
TARGET="$ROOT/targets/$LABEL"
RUNS="$ROOT/runs/$LABEL"
cleanup() {
  rm -rf "$TMP" "$TARGET" "$RUNS" "$ROOT/private/ai/requests/$LABEL.request"
}
trap cleanup EXIT

mkdir -p "$TMP/bin" "$TARGET/recon"
printf '%s\n' 'app.example.com' > "$TMP/scope.txt"
cat > "$TMP/bin/sqlmap" <<'SH'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$SQLMAP_ARGV_LOG"
exit 0
SH
chmod +x "$TMP/bin/sqlmap"
export PATH="$TMP/bin:$PATH"
export HUNT_SCOPE_FILE="$TMP/scope.txt"
export SQLMAP_ARGV_LOG="$TMP/argv.bin"

assert_arg() {
  python3 - "$SQLMAP_ARGV_LOG" "$1" <<'PY'
import sys
args = open(sys.argv[1], "rb").read().decode().split("\0")
args = args[:-1]
if sys.argv[2] not in args:
    raise SystemExit(f"missing expected argv token: {sys.argv[2]}")
PY
}

assert_pair() {
  python3 - "$SQLMAP_ARGV_LOG" "$1" "$2" <<'PY'
import sys
args = open(sys.argv[1], "rb").read().decode().split("\0")[:-1]
try:
    i = args.index(sys.argv[2])
except ValueError:
    raise SystemExit(f"missing option {sys.argv[2]}")
if i + 1 >= len(args) or args[i + 1] != sys.argv[3]:
    raise SystemExit(f"{sys.argv[2]} did not forward expected value {sys.argv[3]}")
PY
}

# Single URL + POST body must reach the actual sqlmap executable.
bash "$ROOT/modules/sqlmap.sh" "$LABEL" -u https://app.example.com/index.php \
  --data 'username=test&password=test' --level 5 --risk 3 \
  --technique BEUSTQ -p username,password --no-auth
assert_pair --data 'username=test&password=test'
assert_pair --level 5
assert_pair --risk 3
assert_pair --technique BEUSTQ
assert_pair -p username,password
assert_arg -u

# Raw request mode must reach sqlmap as -r, without being treated as a URL list.
REQUEST="$TMP/login.request"
printf 'POST /index.php HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=test&password=test' > "$REQUEST"
bash "$ROOT/modules/sqlmap.sh" "$LABEL" -r "$REQUEST" --level 5 --risk 3 \
  --technique=BEUSTQ -p username,password --no-auth
assert_pair -r "$REQUEST"
assert_pair --level 5
assert_pair --risk 3
assert_arg --technique=BEUSTQ

# The long request alias and AI request-directory restriction are enforced.
AI_REQUEST_DIR="$ROOT/private/ai/requests"
mkdir -p "$AI_REQUEST_DIR"
AI_REQUEST="$AI_REQUEST_DIR/$LABEL.request"
cp "$REQUEST" "$AI_REQUEST"
HUNT_AI_EXECUTION=1 bash "$ROOT/modules/sqlmap.sh" "$LABEL" --request "$AI_REQUEST" \
  --level 5 --risk 3 --technique BEUSTQ --no-auth
assert_pair -r "$AI_REQUEST"

# Non-interactive defaults are deterministic at level 3/risk 2/batch.
bash "$ROOT/modules/sqlmap.sh" "$LABEL" -u https://app.example.com/index.php \
  --data 'username=test&password=test' --no-auth </dev/null
assert_arg --level=3
assert_arg --risk=2
assert_arg --batch

echo "SQLmap wrapper argv forwarding passed."
