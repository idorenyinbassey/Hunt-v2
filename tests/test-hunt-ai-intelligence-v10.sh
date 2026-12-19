#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[2])
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from intelligence_v10 import build_report_v10, render_markdown_v10, save_report_v10

label, host = "v10-workspace", "app.example.test"
reports = root / "reports" / label
reports.mkdir(parents=True)
def put(key, value):
    names = {
        "v1":"hunt-ai-intelligence-v1.json",
        "v2":"hunt-ai-intelligence-v2.json",
        "v3":"hunt-ai-validation-v3.json",
        "v4":"hunt-ai-evidence-v4-manifest.json",
        "v5":"hunt-ai-evidence-lifecycle-v5.json",
        "v6":"hunt-ai-dashboard-v6.json",
        "v7":"hunt-ai-case-dossier-v7.json",
        "v9":"hunt-ai-assessment-readiness-v9.json",
    }
    (reports / names[key]).write_text(json.dumps(value), encoding="utf-8")
def base(version, **extra):
    return {"schema_version":version,"target":host,"workspace":label,**extra}

put("v1", base(1))
put("v2", base(2, triage={"leads":[
    {"candidate_url":"https://app.example.test/item?id=1","evidence_sources":["gf_idor.txt"],"triage_priority":"high","triage_score":65},
    {"candidate_url":"https://app.example.test/search?q=x","evidence_sources":["gf_xss.txt"],"triage_priority":"medium","triage_score":50},
]}))
put("v3", base(3, leads=[
    {"candidate_id":"0123456789abcdef","candidate_url":"https://app.example.test/item?id=1","evidence_sources":["gf_idor.txt"],"review_status":"needs_more_evidence"},
    {"candidate_id":"fedcba9876543210","candidate_url":"https://app.example.test/search?q=x","evidence_sources":["gf_xss.txt"],"review_status":"analyst_validated"},
], history=[]))
put("v4", base(4, summary={"changed":1,"missing":0}, files=[]))
put("v5", base(5, summary={"unreferenced_files":2}, evidence=[]))
put("v6", base(6, task_queue=[{"task_state":"gather_evidence"}]))
put("v7", base(7, case_summary={"candidate_cases":2}, cases=[]))
put("v9", base(9, source_status={}, workflow_state="analyst_review_required"))
r = build_report_v10(root, label, host)
assert r["schema_version"] == 10
assert r["workflow_state"] == "analyst_work_required"
assert r["authorization_status"] == "not_assessed" and r["active_testing_permitted"] is False
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert r["summary"]["candidate_tasks"] == 2
assert r["summary"]["review_state_counts"]["evidence_required"] == 1
assert r["summary"]["review_state_counts"]["peer_review"] == 1
assert r["summary"]["evidence_changed_since_snapshot"] == 1
assert r["summary"]["unreferenced_evidence_files"] == 2
assert all(t["vulnerability_status"] == "unconfirmed" for t in r["tasks"])
md = render_markdown_v10(r)
assert "Authorization: **not assessed**" in md
assert "app.example.test" in md
written = save_report_v10(root, label, r)
assert len(written) == 2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# V10 must not modify upstream records.
assert json.loads((reports / "hunt-ai-intelligence-v2.json").read_text())["schema_version"] == 2
# Missing reports remain incomplete, never treated as clean.
(reports / "hunt-ai-intelligence-v1.json").unlink()
missing = build_report_v10(root, label, host)
assert missing["source_status"]["v1"] == "not_available"
assert missing["workflow_state"] == "incomplete_local_records"
# Cross-bound and malformed nested data fail closed.
put("v1", base(1, target="other.example.test"))
blocked = build_report_v10(root, label, host)
assert blocked["workflow_state"] == "source_integrity_blocked"
assert "v1" in blocked["source_integrity_blockers"]
put("v1", base(1))
put("v2", base(2, triage=[]))
nested = build_report_v10(root, label, host)
assert nested["source_status"]["v2"] == "invalid_nested_structure"
assert nested["workflow_state"] == "source_integrity_blocked"
# Symlinked source reports are explicitly blocked.
v1 = reports / "hunt-ai-intelligence-v1.json"
v1.unlink()
v1.symlink_to(reports / "hunt-ai-intelligence-v2.json")
unsafe = build_report_v10(root, label, host)
assert unsafe["source_status"]["v1"] == "unsafe_symlink"
assert unsafe["workflow_state"] == "source_integrity_blocked"
print("HUNT AI Intelligence Engine V10 tests passed")
PY
