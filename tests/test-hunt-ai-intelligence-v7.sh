#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v7.py" "$TMP" <<'PY'
import importlib.util, json, pathlib, sys
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
load("intelligence", sys.argv[1]); v7 = load("intelligence_v7", sys.argv[2])
root = pathlib.Path(sys.argv[3]); label = "v7-workspace"; host = "app.example.com"
d = root / "reports" / label; d.mkdir(parents=True)
def put(name, data): (d / name).write_text(json.dumps(data), encoding="utf-8")
put("hunt-ai-intelligence-v1.json", {"schema_version":1,"target":host,"workspace":label})
put("hunt-ai-intelligence-v2.json", {"schema_version":2,"target":host,"workspace":label,
    "triage":{"leads":[
      {"candidate_url":"https://app.example.com/a?id=1","evidence_sources":["gf_idor.txt"],"triage_priority":"high","triage_score":70},
      {"candidate_url":"https://app.example.com/b?q=2","evidence_sources":["gf_xss.txt"],"triage_priority":"medium","triage_score":40}]}})
put("hunt-ai-validation-v3.json", {"schema_version":3,"target":host,"workspace":label,"leads":[
    {"candidate_id":"0123456789abcdef","candidate_url":"https://app.example.com/a?id=1",
     "evidence_sources":["gf_idor.txt"],"review_status":"analyst_validated","reviewer":"tester",
     "last_reviewed_at":"2026-12-01T10:00:00Z","evidence_references":["evidence/shot.png"]}]})
put("hunt-ai-evidence-v4-manifest.json", {"schema_version":4,"target":host,"workspace":label,
    "summary":{"added":1,"changed":2,"missing":0}})
put("hunt-ai-evidence-lifecycle-v5.json", {"schema_version":5,"target":host,"workspace":label,
    "summary":{"current_evidence_files":2,"unreferenced_files":1},
    "evidence":[{"path":"shot.png","size_bytes":123,"sha256":"abc","lifecycle":"present_unchanged",
                 "referenced_by_analyst_review":True}]})
put("hunt-ai-dashboard-v6.json", {"schema_version":6,"target":host,"workspace":label,
    "dashboard":{"exact_host_urls":5},"task_queue":[
      {"candidate_id":"0123456789abcdef","triage_priority":"high","task_state":"peer_review"},
      {"candidate_id":None,"triage_priority":"medium","task_state":"review_candidate"}]})
r = v7.build_report_v7(root, label, host)
assert r["target_requests"] is False and r["scanner_execution"] is False and r["model_invoked"] is False
assert r["case_summary"]["candidate_cases"] == 2
assert r["case_summary"]["analyst_validated_attestations"] == 1
assert r["cases"][0]["case_disposition"] == "analyst_attested_manual_validation"
assert r["cases"][0]["vulnerability_status"] == "unconfirmed"
assert r["case_summary"]["evidence_changed_since_snapshot"] == 2
assert r["evidence_register"][0]["referenced_by_analyst_review"] is True
assert r["case_summary"]["open_dashboard_tasks"] == 2
md = v7.render_markdown_v7(r)
assert "Case register" in md and "Evidence register" in md and "not independently verified" in " ".join(r["limitations"])
written = v7.save_report_v7(root, label, r)
assert len(written) == 2 and all(p.stat().st_mode & 0o077 == 0 for p in written)
# Missing sources are explicit; a cross-target source must fail closed.
(d / "hunt-ai-intelligence-v1.json").unlink()
r = v7.build_report_v7(root, label, host)
assert r["source_status"]["v1"] == "not_available"
put("hunt-ai-dashboard-v6.json", {"schema_version":6,"target":"other.example.com","workspace":label})
try: v7.build_report_v7(root, label, host)
except ValueError: pass
else: raise AssertionError("cross-target source accepted")
print("HUNT AI Intelligence Engine V7 tests passed")
PY
