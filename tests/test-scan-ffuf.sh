#!/usr/bin/env bash
# Offline regression coverage for FFUF CLI compatibility and scan-stage failures.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
pass=0; fail=0
check() { if [ "$1" -eq 0 ]; then echo "PASS: $2"; pass=$((pass+1)); else echo "FAIL: $2"; fail=$((fail+1)); fi; }

LABEL="ffuf-test-$$"
TMP="$(mktemp -d)"
FAKEBIN="$TMP/bin"
FAKEHOME="$TMP/home"
mkdir -p "$FAKEBIN" "$FAKEHOME/wordlists/SecLists/Discovery/Web-Content"
mkdir -p "$ROOT/targets/$LABEL/recon"
: > "$FAKEHOME/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt"
SCOPE="$TMP/scope.txt"
printf 'example.test\n*.example.test\n' > "$SCOPE"
printf 'https://example.test\n' > "$ROOT/targets/$LABEL/recon/live.txt" 2>/dev/null || {
  mkdir -p "$ROOT/targets/$LABEL/recon"
  printf 'https://example.test\n' > "$ROOT/targets/$LABEL/recon/live.txt"
}
export FAKE_FFUF_ARGS="$TMP/ffuf.args" FAKE_ARJUN_MARKER="$TMP/arjun.called"

cat > "$FAKEBIN/nmap" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$FAKEBIN/ffuf" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" > "$FAKE_FFUF_ARGS"
for arg in "$@"; do
  [ "$arg" = "-silent" ] && { echo "unsupported -silent flag" >&2; exit 64; }
done
has_s=0
for arg in "$@"; do [ "$arg" = "-s" ] && has_s=1; done
[ "$has_s" -eq 1 ] || { echo "missing -s flag" >&2; exit 65; }
exit "${FAKE_FFUF_EXIT:-0}"
EOF
cat > "$FAKEBIN/arjun" <<'EOF'
#!/usr/bin/env bash
: > "$FAKE_ARJUN_MARKER"
exit 0
EOF
chmod +x "$FAKEBIN/"*

cleanup() {
  rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL" "$TMP"
}
trap cleanup EXIT

# Both authenticated and unauthenticated FFUF command sites must use -s.
SILENT_SITES="$(grep -F -- '-rate "$FRATE" -t 20 -s' "$ROOT/modules/scan.sh" | wc -l)"
check $([ "$SILENT_SITES" -eq 2 ] && echo 0 || echo 1) "both FFUF paths use the supported -s flag"

run_scan() {
  local ffuf_exit="$1" output="$2" code=0
  rm -rf "$ROOT/runs/$LABEL" "$FAKE_ARJUN_MARKER" "$FAKE_FFUF_ARGS"
  printf 'YES\nn\ny\n20\ny\n' | env \
    HOME="$FAKEHOME" PATH="$FAKEBIN:$PATH" HUNT_SCOPE_FILE="$SCOPE" \
    FAKE_FFUF_EXIT="$ffuf_exit" FAKE_FFUF_ARGS="$FAKE_FFUF_ARGS" \
    FAKE_ARJUN_MARKER="$FAKE_ARJUN_MARKER" \
    bash "$ROOT/modules/scan.sh" "$LABEL" > "$output" 2>&1 || code=$?
  return "$code"
}

FAIL_OUT="$TMP/failure.out"
CODE=0
run_scan 7 "$FAIL_OUT" || CODE=$?
check $([ "$CODE" -eq 7 ] && echo 0 || echo 1) "FFUF exit code is returned to the caller (got $CODE)"
STATUS="$(find "$ROOT/runs/$LABEL" -path '*/scan/.status' -type f -exec cat {} \; | tail -n1)"
check $([ "$STATUS" = "FAILED (exit 7)" ] && echo 0 || echo 1) "FFUF failure is recorded in the scan stage (got: $STATUS)"
check $(grep -q 'ffuf stage failed' "$FAIL_OUT" && echo 0 || echo 1) "operator receives a clear FFUF failure message"
check $([ ! -e "$FAKE_ARJUN_MARKER" ] && echo 0 || echo 1) "Arjun does not run after FFUF fails"

SUCCESS_OUT="$TMP/success.out"
CODE=0
run_scan 0 "$SUCCESS_OUT" || CODE=$?
STATUS="$(find "$ROOT/runs/$LABEL" -path '*/scan/.status' -type f -exec cat {} \; | tail -n1)"
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "successful FFUF run exits zero"
check $([ "$STATUS" = "SUCCESS" ] && echo 0 || echo 1) "successful scan stage is recorded as SUCCESS"
check $([ -e "$FAKE_ARJUN_MARKER" ] && echo 0 || echo 1) "Arjun continues after successful FFUF"

echo
echo "FFUF compatibility tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
