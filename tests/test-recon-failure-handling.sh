#!/usr/bin/env bash
# Regression test for a real bug found in production use: the original
# recon.sh wrapped its whole pipeline in `{ ...many commands... } > log ||
# EXIT_CODE=$?`. Under `set -e`, that pattern silently swallowed a failure
# in any command except the LAST one in the block -- set -e doesn't trigger
# inside a compound command used as an || operand, and the compound
# command's own exit status is just whatever its last command returned.
# So httpx could crash, producing an empty httpx_full.txt, while gau/
# katana/gf/nuclei (running afterward) still succeeded -- and the script
# reported EXIT_CODE=0, "recon complete". This test drives recon.sh against
# stubbed tools and asserts a mid-pipeline crash is now actually caught,
# while a genuine zero-results run is NOT misreported as a failure.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
pass=0; fail=0
check() { if [ "$1" -eq 0 ]; then echo "PASS: $2"; pass=$((pass+1)); else echo "FAIL: $2"; fail=$((fail+1)); fi; }

FAKEBIN="$(mktemp -d)"
cat > "$FAKEBIN/subfinder" << 'EOF'
#!/bin/bash
for a in "$@"; do [ "$prev" = "-d" ] && DOM="$a"; prev="$a"; done
echo "sub1.$DOM"; exit 0
EOF
cat > "$FAKEBIN/assetfinder" << 'EOF'
#!/bin/bash
echo "sub2.${@: -1}"; exit 0
EOF
cat > "$FAKEBIN/dnsx" << 'EOF'
#!/bin/bash
LF=""; while [ $# -gt 0 ]; do [ "$1" = "-l" ] && LF="$2"; shift; done
cat "$LF"; exit 0
EOF
cat > "$FAKEBIN/httpx" << 'EOF'
#!/bin/bash
LF=""; OF=""
while [ $# -gt 0 ]; do case "$1" in -l) LF="$2"; shift;; -o) OF="$2"; shift;; esac; shift; done
if [ "${FAKE_HTTPX_FAIL:-0}" = "1" ]; then echo "fake crash" >&2; exit 1; fi
: > "$OF"
if [ "${FAKE_HTTPX_EMPTY:-0}" = "1" ]; then exit 0; fi
while IFS= read -r h; do echo "http://$h [200]" >> "$OF"; done < "$LF"
exit 0
EOF
cat > "$FAKEBIN/gau" << 'EOF'
#!/bin/bash
echo "http://sub1.${@: -1}/page"; exit 0
EOF
cat > "$FAKEBIN/katana" << 'EOF'
#!/bin/bash
echo "[katana ran]" >&2; exit 0
EOF
cat > "$FAKEBIN/gf" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$FAKEBIN/nuclei" << 'EOF'
#!/bin/bash
OF=""; while [ $# -gt 0 ]; do [ "$1" = "-o" ] && OF="$2"; shift; done
: > "$OF"; echo "[nuclei ran]" >&2; exit 0
EOF
cat > "$FAKEBIN/anew" << 'EOF'
#!/bin/bash
f="$1"; touch "$f"
while IFS= read -r line; do
  grep -qxF "$line" "$f" 2>/dev/null || { echo "$line" >> "$f"; echo "$line"; }
done
exit 0
EOF
chmod +x "$FAKEBIN"/*

LABEL="recontest-$$"
# scope.txt is gitignored (real scope shouldn't live in git); a fresh clone
# only has the .example until setup.sh bootstraps it. Same fallback here
# so this test doesn't require setup.sh to have run first.
[ -f "$ROOT/config/scope.txt" ] || cp "$ROOT/config/scope.txt.example" "$ROOT/config/scope.txt"
cp "$ROOT/config/scope.txt" "$ROOT/config/scope.txt.bak.$$"
echo "fakecorp.test" >> "$ROOT/config/scope.txt"
cleanup() {
  mv "$ROOT/config/scope.txt.bak.$$" "$ROOT/config/scope.txt"
  rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL" "$FAKEBIN"
}
trap cleanup EXIT

# --- Critical failure: httpx crashes mid-pipeline ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
FAKE_HTTPX_FAIL=1 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >/tmp/recontest_b.out 2>&1 || CODE=$?
check $([ "$CODE" -ne 0 ] && echo 0 || echo 1) "httpx crash: recon.sh exits non-zero (was silently 0 before the fix)"
STATUS=$(cat "$ROOT/runs/$LABEL"/*/recon/.status 2>/dev/null || echo "")
[ -z "$STATUS" ] && { echo "DEBUG: recon crash output:"; cat /tmp/recontest_b.out; }
check $([ "$STATUS" = "FAILED (exit 1)" ] && echo 0 || echo 1) "httpx crash: stage status recorded as FAILED (got: $STATUS)"
check $([ ! -f "$ROOT/targets/$LABEL/recon/live_this_run.txt" ] && echo 0 || echo 1) "httpx crash: katana/nuclei did not run on top of a failed probe"
rm -f /tmp/recontest_b.out

# --- Legitimate zero-results: httpx runs cleanly, finds nothing ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
FAKE_HTTPX_EMPTY=1 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >/tmp/recontest_d.out 2>&1 || CODE=$?
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "httpx clean zero-results: recon.sh still exits 0 (not a failure)"
STATUS=$(cat "$ROOT/runs/$LABEL"/*/recon/.status 2>/dev/null || echo "")
[ "$CODE" -ne 0 ] && { echo "DEBUG: recon zero-results output:"; cat /tmp/recontest_d.out; }
check $([ "$STATUS" = "SUCCESS" ] && echo 0 || echo 1) "httpx clean zero-results: stage status recorded as SUCCESS (got: $STATUS)"
rm -f /tmp/recontest_d.out

# --- Normal success path still works end to end ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >/tmp/recontest_a.out 2>&1 || CODE=$?
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "normal run: exits 0"
LIVECOUNT=$([ -f "$ROOT/targets/$LABEL/recon/live_this_run.txt" ] && wc -l < "$ROOT/targets/$LABEL/recon/live_this_run.txt" || echo 0)
[ "$CODE" -ne 0 ] && { echo "DEBUG: recon normal output:"; cat /tmp/recontest_a.out; }
check $([ "$LIVECOUNT" -eq 3 ] && echo 0 || echo 1) "normal run: live_this_run.txt has the 3 expected hosts (got $LIVECOUNT)"
rm -f /tmp/recontest_a.out

rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"

echo
echo "recon failure-handling tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
