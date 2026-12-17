#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HUNT_ROOT="$TMP"
LABEL="analysis-test"
mkdir -p "$TMP/reports/$LABEL"
cat > "$TMP/reports/$LABEL/findings.csv" <<'CSV'
finding_id,title,asset,severity,date_discovered_utc,affected_endpoint,evidence_ref,reproduction,impact,remediation,status
HUNT-001,"Reflected XSS","app.example.test",High,2026-12-17,"https://app.example.test/search?q=hello&token=supersecret",EV-001,"Reproduce with Authorization: Bearer abcdefghijklmnop",,,Open
HUNT-002,"Reflected XSS","app.example.test",High,2026-12-17,"https://app.example.test/search?q=hello&token=supersecret",,"",,,Open
HUNT-003,"Unverified issue","api.example.test",Critical,2026-12-17,"https://api.example.test/",,"",,,Open
CSV
cat > "$TMP/reports/$LABEL/evidence-index.csv" <<'CSV'
evidence_ref,finding_id,file,tool,tool_version,command_category,run_id,exit_code,collected_at_utc,notes
EV-002,HUNT-002,evidence/shot.png,manual,1,manual,run-1,0,2026-12-17,reviewed
CSV

python3 "$ROOT/ai/analyze.py" "$LABEL"
OUT="$(find "$TMP/private/ai/analysis" -name '*.json' -type f | head -n 1)"
python3 - "$OUT" <<'PY'
import json,sys
d=json.load(open(sys.argv[1],encoding="utf-8"))
assert d["mode"] == "local-read-only"
assert d["finding_count"] == 3
assert len(d["duplicate_groups"]) == 1
assert d["triage_counts"]["insufficient_evidence"] == 1
assert d["triage_counts"]["human_review_required"] == 2
blob=json.dumps(d)
assert "supersecret" not in blob and "abcdefghijklmnop" not in blob
assert "No finding is automatically confirmed" in " ".join(d["limitations"])
assert all(x["triage"] != "confirmed" for x in d["findings"])
print("PASS: read-only triage, duplicate grouping, evidence mapping and secret redaction")
PY
MODE="$(stat -c '%a' "$OUT" 2>/dev/null || stat -f '%Lp' "$OUT")"
[ "$MODE" = "600" ] || { echo "FAIL: output mode is $MODE"; exit 1; }
echo "PASS: private analysis output permissions"
if python3 "$ROOT/ai/analyze.py" "../escape"; then
  echo "FAIL: invalid label accepted"; exit 1
fi
echo "PASS: traversal label rejected"
