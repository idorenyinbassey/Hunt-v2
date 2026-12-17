#!/usr/bin/env python3
"""Read-only, local HUNT report triage. No network access and no scanner dispatch."""
import csv
import json
import os
import re
import sys
import time
import hashlib
from pathlib import Path
from collections import defaultdict

LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:cookie|set-cookie)\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret)\s*[=:]\s*)[^\s&,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([?&](?:token|key|api_key|access_token|session|password)=)[^&#\s]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
]
SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1}
MAX_ROWS = 5000
MAX_FIELD = 2000
MAX_FILE_BYTES = 5 * 1024 * 1024
csv.field_size_limit(MAX_FIELD)


def clean(value):
    value = str(value or "")[:MAX_FIELD]
    value = re.sub(r"[\x00-\x1f\x7f]", " ", value)
    for pattern, replacement in SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return re.sub(r"\s+", " ", value).strip()


def read_csv(path, required):
    if path.is_symlink():
        return [], f"Refusing symlink input: {path.name}"
    if not path.is_file():
        return [], f"Missing {path.name}"
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return [], f"{path.name} exceeds the 5 MiB analysis limit"
    except OSError as exc:
        return [], f"Could not inspect {path.name}: {clean(exc)}"
    rows = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or not set(required).issubset(set(reader.fieldnames)):
                return [], f"Unexpected columns in {path.name}"
            for row in reader:
                if len(rows) >= MAX_ROWS:
                    return rows, f"{path.name} truncated at {MAX_ROWS} rows"
                rows.append({k: clean(v) for k, v in row.items() if k is not None})
    except (OSError, csv.Error) as exc:
        return [], f"Could not read {path.name}: {clean(exc)}"
    return rows, None


def analyze(label, root):
    if not LABEL_RE.fullmatch(label) or label in {".", ".."} or ".." in label:
        raise ValueError("Invalid target label")
    reports_root = root / "reports"
    report_dir = reports_root / label
    if reports_root.is_symlink() or report_dir.is_symlink():
        raise ValueError("Refusing symlink report directory")
    findings, finding_error = read_csv(
        report_dir / "findings.csv",
        {"finding_id", "title", "asset", "severity", "affected_endpoint", "evidence_ref", "reproduction", "status"},
    )
    evidence, evidence_error = read_csv(
        report_dir / "evidence-index.csv", {"evidence_ref", "finding_id", "file", "tool", "run_id"}
    )
    evidence_by_finding = defaultdict(list)
    for item in evidence:
        if item.get("finding_id") and item.get("evidence_ref"):
            evidence_by_finding[item["finding_id"]].append(item["evidence_ref"])

    groups = defaultdict(list)
    results = []
    for row in findings:
        fid = clean(row.get("finding_id"))
        title = clean(row.get("title"))
        asset = clean(row.get("asset"))
        endpoint = clean(row.get("affected_endpoint"))
        sev = clean(row.get("severity")).lower()
        sev = sev if sev in SEVERITY else "unknown"
        key = hashlib.sha256("|".join(x.lower() for x in (title, asset, endpoint)).encode()).hexdigest()[:16]
        groups[key].append(fid)
        refs = [x for x in clean(row.get("evidence_ref")).split() if x]
        refs.extend(evidence_by_finding.get(fid, []))
        refs = sorted(set(clean(x) for x in refs if x))
        reproduction_present = bool(clean(row.get("reproduction")))
        if not refs and not reproduction_present:
            triage = "insufficient-evidence"
            next_step = "Attach a redacted evidence reference and a reproducible test description."
        else:
            triage = "human-review-required"
            next_step = "Manually reproduce safely and verify impact before confirming."
        results.append({
            "finding_id": fid,
            "title": title,
            "asset": asset,
            "affected_endpoint": endpoint,
            "reported_severity": sev,
            "priority_rank": SEVERITY.get(sev, 0),
            "triage": triage,
            "evidence_refs": refs[:30],
            "reproduction_description_present": reproduction_present,
            "operator_status": clean(row.get("status")) or "unspecified",
            "next_step": next_step,
            "duplicate_group": key,
        })

    duplicate_groups = [
        {"group_id": key, "finding_ids": sorted(set(ids))}
        for key, ids in groups.items() if len(set(ids)) > 1
    ]
    results.sort(key=lambda x: (-x["priority_rank"], x["finding_id"]))
    return {
        "schema_version": 1,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "workspace_label": label,
        "mode": "local-read-only",
        "source": "reports/<label>/findings.csv and evidence-index.csv",
        "finding_count": len(results),
        "triage_counts": {
            "insufficient_evidence": sum(x["triage"] == "insufficient-evidence" for x in results),
            "human_review_required": sum(x["triage"] == "human-review-required" for x in results),
        },
        "duplicate_groups": duplicate_groups,
        "warnings": [x for x in (finding_error, evidence_error) if x],
        "limitations": [
            "Scanner alerts are not proof of vulnerabilities.",
            "Reported severity is preserved, not independently verified.",
            "No finding is automatically confirmed or closed as a false positive.",
            "No report content is sent to an AI provider or other network service.",
        ],
        "findings": results,
    }


def main(argv):
    if len(argv) != 2:
        print("Usage: python3 ai/analyze.py <target-label>", file=sys.stderr)
        return 2
    label = argv[1]
    root = Path(os.environ.get("HUNT_ROOT", Path(__file__).resolve().parent.parent)).resolve()
    try:
        result = analyze(label, root)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    private_root = root / "private"
    ai_root = private_root / "ai"
    out_dir = ai_root / "analysis"
    for directory in (private_root, ai_root, out_dir):
        if directory.is_symlink():
            raise SystemExit(f"Refusing symlink private directory: {directory}")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = out_dir / f"{label}-{stamp}.json"
    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(f"Read-only analysis saved: {out}")
    print(f"Findings: {result['finding_count']} | insufficient evidence: {result['triage_counts']['insufficient_evidence']} | human review: {result['triage_counts']['human_review_required']} | duplicate groups: {len(result['duplicate_groups'])}")
    if result["warnings"]:
        for warning in result["warnings"]:
            print(f"Warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
