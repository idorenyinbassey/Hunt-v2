#!/usr/bin/env bash
# Offline tests for deterministic HUNT AI Intelligence Engine V2.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$ROOT/ai/intelligence.py" "$ROOT/ai/intelligence_v2.py" "$TMP" <<'PY'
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
root = pathlib.Path(sys.argv[3])
recon = root / "targets" / "v2-workspace" / "recon"
recon.mkdir(parents=True)

(recon / "urls.txt").write_text(
    "https://app.example.com/item?id=123\n"
    "https://app.example.com/home\n"
    "https://outside.example.com/item?id=1\n"
    "https://sub.app.example.com/item?id=2\n",
    encoding="utf-8",
)
(recon / "gf_xss.txt").write_text(
    "https://app.example.com/item?id=123\n"
    "https://app.example.com/item?id=123\n"
    "https://outside.example.com/x?q=1\n",
    encoding="utf-8",
)
(recon / "gf_sqli.txt").write_text(
    "https://app.example.com/item?id=123\n", encoding="utf-8"
)
(recon / "gf_lfi.txt").write_text(
    "https://app.example.com/download?file=report.pdf\n", encoding="utf-8"
)
(recon / "gf_redirect.txt").write_text(
    "https://app.example.com/item?id=123\n", encoding="utf-8"
)
for name in ("gf_ssrf.txt", "gf_idor.txt", "gf_rce.txt"):
    (recon / name).write_text("", encoding="utf-8")

base_report = base.build_report(root, "v2-workspace", "app.example.com")
report = v2.build_report_v2(root, "v2-workspace", "app.example.com", base_report)
leads = report["triage"]["leads"]
assert report["schema_version"] == 2
assert report["scanner_execution"] is False
assert report["model_invoked"] is False
assert report["evidence_quality"]["unique_exact_host_candidates"] == 2
assert report["evidence_quality"]["cross_category_correlations"] == 1
assert report["triage"]["priority_counts"]["high"] == 1
assert report["triage"]["priority_counts"]["low"] == 1

correlated = next(item for item in leads if item["candidate_url"].endswith("item?id=123"))
assert correlated["evidence_sources"] == ["gf_redirect.txt", "gf_sqli.txt", "gf_xss.txt"]
assert correlated["corroborated_by_urls_txt"] is True
assert correlated["triage_priority"] == "high"
assert correlated["finding_status"] == "unvalidated_candidate"
assert correlated["vulnerability_confidence"] == "unconfirmed"
assert correlated["query_parameter_names"] == ["id"]

lfi = next(item for item in leads if "download" in item["candidate_url"])
assert lfi["triage_priority"] == "low"
assert "gf_lfi.txt" in lfi["evidence_sources"]
assert all("outside.example.com" not in item["candidate_url"] for item in leads)
assert all("sub.app.example.com" not in item["candidate_url"] for item in leads)

markdown = v2.render_markdown_v2(report)
assert "not confirmed findings" in markdown
assert "Model invocation: **No**" in markdown
written = v2.save_report_v2(root, "v2-workspace", report)
assert len(written) == 2
saved = json.loads(written[0].read_text(encoding="utf-8"))
assert saved["triage"]["leads"][0]["finding_status"] == "unvalidated_candidate"
assert all(path.stat().st_mode & 0o077 == 0 for path in written)

# Missing URL evidence is explicit and cannot create corroboration.
(recon / "urls.txt").unlink()
base_report = base.build_report(root, "v2-workspace", "app.example.com")
missing = v2.build_report_v2(root, "v2-workspace", "app.example.com", base_report)
assert missing["evidence_quality"]["urls_txt_status"] == "missing"
assert all(not item["corroborated_by_urls_txt"] for item in missing["triage"]["leads"])

# Unsafe GF input is not followed and cannot become a lead.
(recon / "gf_xss.txt").unlink()
(recon / "gf_xss.txt").symlink_to(recon / "gf_sqli.txt")
unsafe = v2.build_report_v2(root, "v2-workspace", "app.example.com", base_report)
assert unsafe["evidence_quality"]["gf_sources"]["gf_xss.txt"]["status"] == "unsafe_symlink"

print("HUNT AI Intelligence Engine V2 tests passed")
PY
