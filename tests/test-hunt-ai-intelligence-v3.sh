#!/usr/bin/env bash
# Offline tests for HUNT AI Intelligence Engine V3.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v2.py" "$ROOT/ai/intelligence_v3.py" "$TMP" <<'PY'
import importlib.util
import json
import pathlib
import sys

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

base = load("intelligence", sys.argv[1])
v2 = load("intelligence_v2", sys.argv[2])
v3 = load("intelligence_v3", sys.argv[3])
root = pathlib.Path(sys.argv[4])
label, host = "v3-workspace", "app.example.com"
recon = root / "targets" / label / "recon"
recon.mkdir(parents=True)
(recon / "urls.txt").write_text("https://app.example.com/item?id=7\n", encoding="utf-8")
(recon / "gf_xss.txt").write_text("https://app.example.com/item?id=7\n", encoding="utf-8")
for name in ("gf_sqli.txt", "gf_ssrf.txt", "gf_redirect.txt", "gf_lfi.txt", "gf_idor.txt", "gf_rce.txt"):
    (recon / name).write_text("", encoding="utf-8")

base_report = base.build_report(root, label, host)
v2_report = v2.build_report_v2(root, label, host, base_report)
candidate = v2_report["triage"]["leads"][0]
cid = v3.candidate_id(host, candidate)
assert len(cid) == 16
initial = v3.build_report_v3(root, label, host, v2_report)
assert initial["review_status_counts"]["unreviewed"] == 1
assert initial["target_requests"] is False
assert initial["scanner_execution"] is False
assert initial["model_invoked"] is False

for status, note, refs in (
    ("analyst_validated", "too short", []),
    ("unknown", "not a supported state", []),
):
    try:
        v3.record_review_v3(root, label, host, cid, status, "tester", note, refs)
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid review was accepted.")

v3.record_review_v3(root, label, host, cid, "analyst_validated", "tester",
    "Manually reproduced with the supplied non-sensitive evidence record.",
    ["evidence/response-001.txt#L1-L12"])
report = v3.build_report_v3(root, label, host, v2_report)
lead = report["leads"][0]
assert lead["review_status"] == "analyst_validated"
assert lead["vulnerability_confidence"] == "analyst_attested_manual_validation"
assert lead["review_event_count"] == 1
assert report["review_status_counts"]["analyst_validated"] == 1

v3.record_review_v3(root, label, host, cid, "needs_more_evidence", "reviewer2",
    "Need a second independent response sample.", [])
report = v3.build_report_v3(root, label, host, v2_report)
assert len(report["history"]) == 2
assert report["leads"][0]["review_status"] == "needs_more_evidence"
assert report["leads"][0]["review_event_count"] == 2
assert report["history"][0]["status"] == "analyst_validated"

try:
    v3.record_review_v3(root, label, host, cid, "false_positive", "tester", "no", [])
except ValueError:
    pass
else:
    raise AssertionError("False-positive without a reason was accepted.")
try:
    v3.record_review_v3(root, label, host, cid, "in_review", "tester", "reviewing",
        ["same-ref", "same-ref"])
except ValueError:
    pass
else:
    raise AssertionError("Duplicate evidence refs were accepted.")

oversized_path = root / "reports" / label / "oversized-ledger.json"
oversized_ledger = v3._empty_ledger(host, label)
oversized_ledger["history"].append({"note": "x" * (2 * 1024 * 1024)})
try:
    v3._write_ledger(oversized_path, oversized_ledger)
except ValueError as exc:
    assert "2 MiB" in str(exc)
else:
    raise AssertionError("Oversized ledger write was accepted.")
assert not oversized_path.exists(), "Oversized ledger must not leave a partial file."

markdown = v3.render_markdown_v3(report)
assert "read-only manual evidence review" in markdown
assert "Target requests: **No**" in markdown
written = v3.save_report_v3(root, label, report)
assert len(written) == 2
assert all(path.stat().st_mode & 0o077 == 0 for path in written)
ledger = root / "reports" / label / "hunt-ai-validation-v3-ledger.json"
assert json.loads(ledger.read_text(encoding="utf-8"))["history"][0]["status"] == "analyst_validated"

try:
    v3.build_report_v3(root, label, "other.example.com")
except ValueError:
    pass
else:
    raise AssertionError("Cross-target ledger reuse was accepted.")

ledger.unlink()
ledger.symlink_to(recon / "urls.txt")
try:
    v3.build_report_v3(root, label, host)
except ValueError:
    pass
else:
    raise AssertionError("Symlinked ledger was accepted.")

print("HUNT AI Intelligence Engine V3 tests passed")
PY
