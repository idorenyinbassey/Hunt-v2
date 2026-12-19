#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from intelligence_v12 import build_report_v12, render_markdown_v12, save_report_v12
root=pathlib.Path(sys.argv[2])
label,host="v12-workspace","app.example.test"
directory=root/"reports"/label
directory.mkdir(parents=True)
source={
 "schema_version":11,"target":host,"workspace":label,
 "analysis_mode":"read_only_advisory_assessment_planning",
 "workflow_state":"analyst_plan_ready","authorization_status":"not_assessed",
 "active_testing_permitted":False,"plan_is_executable":False,
 "target_requests":False,"scanner_execution":False,"model_invoked":False,
 "summary":{"planned_tasks":1},
 "tasks":[{"task_id":"final_manual_review","title":"Manual review",
  "execution_mode":"manual_analyst","completion_requires_analyst":True}]}
path=directory/"hunt-ai-assessment-plan-v11.json"
path.write_text(json.dumps(source),encoding="utf-8")
actions=[{"module":"xsstrike","auth":False},{"module":"dalfox","auth":True}]
r=build_report_v12(root,label,host,True,False,actions)
assert r["preflight_state"]=="operator_review_required"
assert r["eligible_action_pairs"]==actions
assert r["authorization_status"]=="not_assessed"
assert r["approval_granted"] is False and r["execution_started"] is False
assert r["active_testing_permitted"] is False
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert r["gates"]["written_authorization"]=="operator_must_verify_outside_hunt"
assert "not approval" in r["next_step"]
md=render_markdown_v12(r)
assert "Approval granted: **No**" in md and "xsstrike" in md
written=save_report_v12(root,label,r)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# STOP, failed scope, and malformed action inventory all fail closed.
assert build_report_v12(root,label,host,True,True,actions)["preflight_state"]=="preflight_blocked"
assert "scope_not_revalidated" in build_report_v12(root,label,host,False,False,actions)["blockers"]
assert "action_inventory_invalid" in build_report_v12(root,label,host,True,False,[{"module":"shell","auth":False}])["blockers"]
assert build_report_v12(root,label,host,True,False,[])["preflight_state"]=="no_eligible_actions"
prereq=build_report_v12(root,label,host,True,False,actions)
# A V11 plan that still needs upstream records must not advance to review.
path.write_text(json.dumps({**source,"workflow_state":"prerequisites_required"}),encoding="utf-8")
assert "v11_prerequisites_not_complete" in build_report_v12(root,label,host,True,False,actions)["blockers"]
path.write_text(json.dumps(source),encoding="utf-8")
# Missing and cross-bound V11 sources cannot produce a reviewable packet.
path.unlink()
missing=build_report_v12(root,label,host,True,False,actions)
assert missing["preflight_state"]=="preflight_blocked"
assert missing["source_v11_status"]=="not_available"
path.write_text(json.dumps({**source,"target":"other.example.test"}),encoding="utf-8")
cross=build_report_v12(root,label,host,True,False,actions)
assert cross["source_v11_status"]=="binding_or_schema_mismatch"
path.write_text(json.dumps({**source,"tasks":[{"task_id":"bad","title":"bad","execution_mode":"execute","completion_requires_analyst":False}]}),encoding="utf-8")
malformed=build_report_v12(root,label,host,True,False,actions)
assert malformed["source_v11_status"]=="invalid_nested_structure"
path.unlink()
path.symlink_to(directory/"missing.json")
unsafe=build_report_v12(root,label,host,True,False,actions)
assert unsafe["source_v11_status"]=="unsafe_symlink"
print("HUNT AI Intelligence Engine V12 tests passed")
PY
