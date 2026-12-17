#!/usr/bin/env bash
# Offline integration test for auth.sh. All HTTP and age commands are fakes;
# no credentials or traffic leave this test process.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TEST_TMP="$(mktemp -d)"
LABEL="auth-test-$(date +%s)-${RANDOM}"
FAKEBIN="$TEST_TMP/bin"
mkdir -p "$FAKEBIN" "$TEST_TMP/tmp"
chmod 700 "$TEST_TMP" "$FAKEBIN" "$TEST_TMP/tmp"
cleanup() {
  rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
  rm -f "$ROOT/private/sessions/data/$LABEL.age" "$ROOT/private/sessions/metadata/$LABEL.meta"
  rm -rf "$TEST_TMP"
}
trap cleanup EXIT

export TMPDIR="$TEST_TMP/tmp"
export HUNT_SCOPE_FILE="$TEST_TMP/scope.txt"
export HUNT_STOP_FILE="$TEST_TMP/STOP"
export FAKE_CURL_AUDIT="$TEST_TMP/curl-audit"
export FAKE_EXPECT_USER="hunt-test-user"
export FAKE_EXPECT_PASSWORD="hunt-test-password"
export FAKE_EXPECT_CSRF="csrf-test-value"
export FAKE_EXPECT_COOKIE="Cookie: sessionid=fake-cookie-value"
export FAKE_AGE_STORE="$TEST_TMP/age-plaintext"
printf 'example.test\n' > "$HUNT_SCOPE_FILE"

cat > "$FAKEBIN/curl" <<'CURL'
#!/usr/bin/env bash
args=("$@")
out=""
jar=""
want_code=0
specs=()
header_file=""
referer=0
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[$i]}" in
    -o) out="${args[$((i+1))]}" ;;
    -c) jar="${args[$((i+1))]}" ;;
    -w) want_code=1 ;;
    -e) referer=1 ;;
    --data-urlencode) specs+=("${args[$((i+1))]}") ;;
    -H)
      header_spec="${args[$((i+1))]}"
      [[ "$header_spec" == @* ]] && header_file="${header_spec#@}"
      ;;
  esac
done

clean=1
for arg in "${args[@]}"; do
  case "$arg" in
    *"$FAKE_EXPECT_USER"*|*"$FAKE_EXPECT_PASSWORD"*|*"$FAKE_EXPECT_CSRF"*|*"$FAKE_EXPECT_COOKIE"*) clean=0 ;;
  esac
done
printf 'argv_clean=%s\n' "$clean" >> "$FAKE_CURL_AUDIT"

# The POST request must contain all three expected form fields. A fake
# session cookie must never be issued for an empty or incomplete POST.
if [ "$referer" -eq 1 ]; then
  [ "${#specs[@]}" -eq 3 ] || { echo "POST missing expected credential/CSRF fields" >&2; exit 99; }
fi

for spec in "${specs[@]}"; do
  value_file="${spec#*@}"
  [[ "$value_file" =~ ^/dev/fd/[0-9]+$ ]] || { echo "credential value was not passed through an inherited file descriptor" >&2; exit 90; }
  [ -r "$value_file" ] || { echo "credential descriptor is not readable" >&2; exit 91; }
  case "$spec" in
    username@*) [ "$(cat "$value_file")" = "$FAKE_EXPECT_USER" ] || exit 92 ;;
    password@*) [ "$(cat "$value_file")" = "$FAKE_EXPECT_PASSWORD" ] || exit 93 ;;
    csrf_token@*) [ "$(cat "$value_file")" = "$FAKE_EXPECT_CSRF" ] || exit 94 ;;
    *) echo "unexpected form field" >&2; exit 95 ;;
  esac
  printf 'credential_fd=%s\n' "$value_file" >> "$FAKE_CURL_AUDIT"
done

if [ -n "$header_file" ]; then
  [ -f "$header_file" ] || { echo "missing cookie header file" >&2; exit 96; }
  [ "$(stat -c '%a' "$header_file")" = "600" ] || { echo "unsafe cookie header file permissions" >&2; exit 97; }
  [ "$(cat "$header_file")" = "$FAKE_EXPECT_COOKIE" ] || { echo "cookie header content mismatch (expected=[$FAKE_EXPECT_COOKIE] actual=[$(cat "$header_file")])" >&2; exit 98; }
  printf 'private_file=%s\n' "$header_file" >> "$FAKE_CURL_AUDIT"
fi

if [ -n "$out" ]; then
  case "$out" in
    */login_page.html)
      printf '<input name="csrf_token" value="%s">\n' "$FAKE_EXPECT_CSRF" > "$out" ;;
    */test_page.html|*/auth_test.html)
      printf 'Logout\n' > "$out" ;;
    *)
      : > "$out" ;;
  esac
fi
if [ -n "$jar" ] && [ ! -f "$jar" ]; then
  printf 'example.test\tFALSE\t/\tFALSE\t0\tsessionid\tfake-cookie-value\n' > "$jar"
fi
[ "$want_code" -eq 1 ] && printf '200'
exit 0
CURL
cat > "$FAKEBIN/age" <<'AGE'
#!/usr/bin/env bash
out=""
decrypt=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) decrypt=1; shift ;;
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$decrypt" -eq 1 ]; then
  [ -s "$FAKE_AGE_STORE" ] || exit 1
  cat "$FAKE_AGE_STORE"
  exit 0
fi
[ -n "$out" ] || exit 1
cat > "$FAKE_AGE_STORE"
printf 'fake-age-ciphertext' > "$out"
AGE
chmod 700 "$FAKEBIN/curl" "$FAKEBIN/age"

OUTPUT="$TEST_TMP/auth-output"
INPUT=$(printf 'YES\nhttps://example.test/login\n\nusername\npassword\n%s\n%s\ncsrf_token\nhttps://example.test/dashboard\nLogout\n' "$FAKE_EXPECT_USER" "$FAKE_EXPECT_PASSWORD")
if ! printf '%s\n' "$INPUT" | PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/auth.sh" "$LABEL" login >"$OUTPUT" 2>&1; then
  echo "FAIL: mocked login command failed; auth transcript follows:"
  cat "$OUTPUT"
  exit 1
fi

CONFIG="$ROOT/targets/$LABEL/loot/auth/config.env"
SESSION="$ROOT/private/sessions/data/$LABEL.age"
META="$ROOT/private/sessions/metadata/$LABEL.meta"

[ -f "$CONFIG" ] || { echo "FAIL: auth config was not created"; exit 1; }
[ -f "$SESSION" ] || { echo "FAIL: encrypted session file was not created"; exit 1; }
[ -f "$META" ] || { echo "FAIL: session metadata was not created"; exit 1; }
grep -qx "host=example.test" "$META" || { echo "FAIL: session metadata is not bound to the login host"; exit 1; }
grep -qx "payload_version=1" "$META" || { echo "FAIL: session metadata lacks encrypted payload version"; exit 1; }
[ "$(stat -c '%a' "$CONFIG")" = "600" ] || { echo "FAIL: auth config permissions are not 600"; exit 1; }
[ "$(stat -c '%a' "$SESSION")" = "600" ] || { echo "FAIL: session permissions are not 600"; exit 1; }

if grep -qE "$FAKE_EXPECT_USER|$FAKE_EXPECT_PASSWORD|$FAKE_EXPECT_CSRF" "$CONFIG" "$OUTPUT" "$SESSION"; then
  echo "FAIL: a credential value appeared in config, output, or session ciphertext"
  exit 1
fi

# Exercise session verification too: cookie data must be read from a private
# header file, not interpolated into curl's command-line arguments.
if ! PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/auth.sh" "$LABEL" test >"$TEST_TMP/auth-test-output" 2>&1; then
  echo "FAIL: saved-session verification command failed; transcript follows:"
  cat "$TEST_TMP/auth-test-output"
  exit 1
fi
grep -q 'Session looks valid' "$TEST_TMP/auth-test-output" || {
  echo "FAIL: saved-session verification did not succeed; transcript follows:"
  cat "$TEST_TMP/auth-test-output"
  exit 1
}
python3 - "$FAKE_AGE_STORE" "$LABEL" "$FAKE_EXPECT_COOKIE" <<'PYEOF'
import json, sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
assert payload["version"] == 1
assert payload["label"] == sys.argv[2]
assert payload["host"] == "example.test"
assert payload["cookie"] == sys.argv[3]
print("PASS: encrypted session plaintext contains immutable label and host binding")
PYEOF

[ "$(grep -c '^argv_clean=1$' "$FAKE_CURL_AUDIT")" -eq 4 ] || { echo "FAIL: a curl invocation exposed a credential or cookie in argv"; exit 1; }

# Auth status banners must say only enabled/none, never interpolate a cookie.
if grep -Eq 'Auth:.*\$\{COOKIE_(LINE|STR).*:-none' "$ROOT/modules/sqlmap.sh" "$ROOT/modules/wpscan.sh"; then
  echo "FAIL: an auth status banner can print a session cookie"
  exit 1
fi

while IFS= read -r path; do
  [ ! -e "$path" ] || { echo "FAIL: temporary secret file was not cleaned up"; exit 1; }
done < <(sed -n 's/^private_file=//p' "$FAKE_CURL_AUDIT")

echo "PASS: auth login and verification keep credentials/cookies out of curl argv, stream credential FDs, and clean up"
