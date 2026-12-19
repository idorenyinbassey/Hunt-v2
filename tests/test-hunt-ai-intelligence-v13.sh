#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT" "$TMP" <<'PY'
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from intelligence_v13 import build_report_v13, record_case_event_v13, render_markdown_v13, save_report_v13
root=pathlib.Path(sys.argv[2])
label,host="v13-workspace","app.example.test"
directory=root/"reports"/label
directory.mkdir(parents=True)
candidate="0123456789abcdef"
v3={"schema_version":3,"target":host,"workspace":label,"leads":[
 {"candidate_id":candidate,"candidate_url":"https://app.example.test/item?id=1",
  "evidence_sources":["gf_idor"],"review_status":"in_review"}]}
(directory/"hunt-ai-validation-v3.json").write_text(json.dumps(v3),encoding="utf-8")
# First case event; state machine rejects skipping lifecycle stages.
event=record_case_event_v13(root,label,host,candidate,"open","analyst","Open case for triage",[])
assert event["previous_status"] is None
record_case_event_v13(root,label,host,candidate,"remediation_planned","analyst","Document a proposed fix",[])
try:
 record_case_event_v13(root,label,host,candidate,"remediated_verified","analyst","Skip stages",["evidence/fix.txt"])
 raise AssertionError("invalid transition accepted")
except ValueError: pass
record_case_event_v13(root,label,host,candidate,"remediation_in_progress","engineer","Implement server-side control",[])
record_case_event_v13(root,label,host,candidate,"ready_for_verification","engineer","Fix deployed to test environment",[])
try:
 record_case_event_v13(root,label,host,candidate,"remediated_verified","reviewer","Verified",[])
 raise AssertionError("verification without evidence accepted")
except ValueError: pass
record_case_event_v13(root,label,host,candidate,"remediated_verified","reviewer","Manual verification recorded",["evidence/verification-notes.txt"])
report=build_report_v13(root,label,host)
assert report["case_summary"]["total_cases"]==1
case=report["cases"][0]
assert case["case_status"]=="remediated_verified"
assert case["vulnerability_status"]=="unconfirmed"
assert report["authorization_status"]=="not_assessed"
assert report["active_testing_permitted"] is False
assert report["target_requests"] is False and report["scanner_execution"] is False
assert report["model_invoked"] is False
assert report["case_summary"]["ledger_events"]==5
md=render_markdown_v13(report)
assert "Case Management and Remediation" in md and "remediated_verified" in md
written=save_report_v13(root,label,report)
assert len(written)==2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Reject unknown candidate, malformed ID, terminal transition, and cross-host ledger.
try:
 record_case_event_v13(root,label,host,"ffffffffffffffff","open","a","unknown candidate",[])
 raise AssertionError("unknown candidate accepted")
except ValueError: pass
try:
 record_case_event_v13(root,label,host,candidate,"ready_for_verification","a","bad transition",[])
 raise AssertionError("invalid transition accepted")
except ValueError: pass
ledger=directory/"hunt-ai-case-ledger-v13.json"
data=json.loads(ledger.read_text())
ledger.write_text(json.dumps({**data,"target":"other.example.test"}))
try:
 build_report_v13(root,label,host)
 raise AssertionError("cross-host ledger accepted")
except ValueError: pass
ledger.unlink()
ledger.symlink_to(directory/"missing-ledger.json")
try:
 build_report_v13(root,label,host)
 raise AssertionError("symlinked ledger accepted")
except ValueError: pass
print("HUNT AI Intelligence Engine V13 tests passed")
PY
