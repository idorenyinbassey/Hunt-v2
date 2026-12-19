#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from intelligence_v11 import build_report_v11, render_markdown_v11, save_report_v11
root = pathlib.Path(sys.argv[2])
label, host = "v11-workspace", "app.example.test"
directory = root / "reports" / label
directory.mkdir(parents=True)
source = {
 "schema_version":10, "target":host, "workspace":label,
 "workflow_state":"analyst_work_required", "authorization_status":"not_assessed",
 "active_testing_permitted":False, "target_requests":False,
 "scanner_execution":False, "model_invoked":False,
 "source_status":{"v1":"available"},
 "summary":{"review_state_counts":{"awaiting_review":1,"in_progress":0,
  "evidence_required":1,"peer_review":1,"closed_false_positive":0},
  "evidence_changed_since_snapshot":1,"evidence_missing_since_snapshot":0,
  "unreferenced_evidence_files":2,"open_dashboard_tasks":1},
 "tasks":[
  {"candidate_id":"0123456789abcdef","workflow_state":"awaiting_review",
   "vulnerability_status":"unconfirmed","triage_priority":"high"},
  {"candidate_id":"fedcba9876543210","workflow_state":"evidence_required",
   "vulnerability_status":"unconfirmed","triage_priority":"medium"},
  {"candidate_id":None,"workflow_state":"peer_review",
   "vulnerability_status":"unconfirmed","triage_priority":"low"}]}
path=directory/"hunt-ai-analyst-workflow-v10.json"
path.write_text(json.dumps(source),encoding="utf-8")
r=build_report_v11(root,label,host)
assert r["schema_version"] == 11
assert r["workflow_state"] == "analyst_plan_ready"
assert r["authorization_status"] == "not_assessed"
assert r["active_testing_permitted"] is False and r["plan_is_executable"] is False
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert r["summary"]["planned_tasks"] == 8
assert any(t["task_id"]=="review_0123456789abcdef" for t in r["tasks"])
assert any(t["task_id"]=="evidence_fedcba9876543210" for t in r["tasks"])
assert any(t["task_id"]=="reconcile_evidence" for t in r["tasks"])
md=render_markdown_v11(r)
assert "Executable plan: **No**" in md and "Manual analyst" in md
written=save_report_v11(root,label,r)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Missing, unsafe, cross-bound, and malformed sources fail closed.
path.unlink()
missing=build_report_v11(root,label,host)
assert missing["workflow_state"]=="planning_blocked"
assert missing["source_v10_status"]=="not_available"
path.write_text(json.dumps({**source,"target":"other.example.test"}),encoding="utf-8")
cross=build_report_v11(root,label,host)
assert cross["source_v10_status"]=="binding_or_schema_mismatch"
path.write_text(json.dumps({**source,"tasks":[{"workflow_state":"exec","vulnerability_status":"confirmed"}]}),encoding="utf-8")
malformed=build_report_v11(root,label,host)
assert malformed["source_v10_status"]=="invalid_nested_structure"
path.unlink()
path.symlink_to(directory/"absent.json")
unsafe=build_report_v11(root,label,host)
assert unsafe["source_v10_status"]=="unsafe_symlink"
print("HUNT AI Intelligence Engine V11 tests passed")
PY
