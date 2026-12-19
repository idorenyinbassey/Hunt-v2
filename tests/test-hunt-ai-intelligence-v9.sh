#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[2])
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from intelligence_v9 import build_report_v9, render_markdown_v9, save_report_v9

label, host = "v9-workspace", "app.example.test"
(root / "targets" / label / "recon").mkdir(parents=True)
(root / "targets" / label / "recon" / "urls.txt").write_text(
    "https://app.example.test/search?q=redacted\nhttps://outside.invalid/\n",
    encoding="utf-8")
(root / "config").mkdir()
(root / "config" / "scope.txt").write_text(host + "\n", encoding="utf-8")
reports = root / "reports" / label
reports.mkdir(parents=True)
def put(filename, value):
    (reports / filename).write_text(json.dumps(value), encoding="utf-8")
for version, filename in [
    (1,"hunt-ai-intelligence-v1.json"), (2,"hunt-ai-intelligence-v2.json"),
    (3,"hunt-ai-validation-v3.json"), (4,"hunt-ai-evidence-v4-manifest.json"),
    (5,"hunt-ai-evidence-lifecycle-v5.json"), (6,"hunt-ai-dashboard-v6.json"),
    (7,"hunt-ai-case-dossier-v7.json")]:
    put(filename, {"schema_version":version,"target":host,"workspace":label})
put("hunt-ai-intelligence-v2.json", {"schema_version":2,"target":host,"workspace":label,
    "triage":{"leads":[{"candidate_url":"https://app.example.test/?id=1"}]}})
put("hunt-ai-validation-v3.json", {"schema_version":3,"target":host,"workspace":label,
    "leads":[{"review_status":"needs_more_evidence"}]})
put("hunt-ai-evidence-v4-manifest.json", {"schema_version":4,"target":host,"workspace":label,
    "summary":{"changed":1,"missing":0}})
put("hunt-ai-evidence-lifecycle-v5.json", {"schema_version":5,"target":host,"workspace":label,
    "summary":{"unreferenced_files":2}})
put("hunt-ai-dashboard-v6.json", {"schema_version":6,"target":host,"workspace":label,
    "task_queue":[{"task_state":"review_candidate"}]})
put("hunt-ai-case-dossier-v7.json", {"schema_version":7,"target":host,"workspace":label,
    "case_summary":{"candidate_cases":1}})
r = build_report_v9(root, label, host)
assert r["schema_version"] == 9
assert r["workflow_state"] == "analyst_review_required"
assert r["active_testing_permitted"] is False and r["authorization_status"] == "not_assessed"
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert r["workspace_context"]["exact_host_urls"] == 1
assert r["analyst_context"]["review_counts"]["needs_more_evidence"] == 1
assert r["analyst_context"]["evidence_changed_since_snapshot"] == 1
assert r["analyst_context"]["unreferenced_evidence_files"] == 2
md = render_markdown_v9(r)
assert "Authorization: **not assessed**" in md
assert "redacted" not in md and "outside.invalid" not in md
written = save_report_v9(root, label, r)
assert len(written) == 2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Missing source reports are explicit and never interpreted as secure.
(reports / "hunt-ai-intelligence-v1.json").unlink()
missing = build_report_v9(root, label, host)
assert missing["source_status"]["v1"] == "not_available"
assert missing["workflow_state"] == "incomplete_local_records"
# A source report bound to another host fails closed.
put("hunt-ai-intelligence-v1.json", {"schema_version":1,"target":"other.example.test","workspace":label})
blocked = build_report_v9(root, label, host)
assert blocked["source_status"]["v1"] == "binding_or_schema_mismatch"
assert blocked["workflow_state"] == "source_integrity_blocked"
print("HUNT AI Intelligence Engine V9 tests passed")
PY
