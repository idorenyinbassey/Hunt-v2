#!/usr/bin/env python3
"""HUNT AI V7: deterministic local case dossier assembled from V1-V6 reports."""
import json
import os
import tempfile
from pathlib import Path
from intelligence import _report_directory

MAX_SOURCE_BYTES = 5 * 1024 * 1024
SOURCES = {
    "v1": ("hunt-ai-intelligence-v1.json", 1),
    "v2": ("hunt-ai-intelligence-v2.json", 2),
    "v3": ("hunt-ai-validation-v3.json", 3),
    "v4": ("hunt-ai-evidence-v4-manifest.json", 4),
    "v5": ("hunt-ai-evidence-lifecycle-v5.json", 5),
    "v6": ("hunt-ai-dashboard-v6.json", 6),
}


def _load(directory, key, label, hostname):
    filename, version = SOURCES[key]
    path = directory / filename
    if path.is_symlink():
        raise ValueError(f"{key.upper()} source report is a symlink.")
    if not path.exists():
        return None, "not_available"
    if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"{key.upper()} source report is unsafe or exceeds 5 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{key.upper()} source report is invalid JSON.") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != version
            or data.get("target") != hostname or data.get("workspace") != label):
        raise ValueError(f"{key.upper()} source report schema or workspace binding is invalid.")
    return data, "available"


def _case_register(v2, v3):
    reviewed = {}
    if v3:
        for item in v3.get("leads", []):
            if isinstance(item, dict):
                key = (item.get("candidate_url"), tuple(item.get("evidence_sources", [])))
                reviewed[key] = item
    cases = []
    leads = v2.get("triage", {}).get("leads", []) if v2 else []
    for lead in leads:
        if not isinstance(lead, dict):
            continue
        sources = lead.get("evidence_sources", [])
        review = reviewed.get((lead.get("candidate_url"), tuple(sources)), {})
        status = review.get("review_status", "unreviewed")
        cases.append({
            "candidate_id": review.get("candidate_id"),
            "candidate_url": lead.get("candidate_url"),
            "evidence_sources": sources,
            "triage_priority": lead.get("triage_priority", "low"),
            "triage_score": lead.get("triage_score"),
            "analyst_review_status": status,
            "reviewer": review.get("reviewer"),
            "last_reviewed_at": review.get("last_reviewed_at"),
            "evidence_references": review.get("evidence_references", []),
            "case_disposition": (
                "analyst_closed_false_positive" if status == "false_positive"
                else "analyst_attested_manual_validation" if status == "analyst_validated"
                else "open_for_manual_review"
            ),
            "vulnerability_status": "unconfirmed",
        })
    cases.sort(key=lambda x: ({"high": 0, "medium": 1, "low": 2}.get(x["triage_priority"], 3),
                              str(x["candidate_id"] or x["candidate_url"])))
    return cases


def build_report_v7(root, label, hostname):
    directory = _report_directory(Path(root).resolve(), label)
    sources, status = {}, {}
    for key in SOURCES:
        sources[key], status[key] = _load(directory, key, label, hostname)
    v4, v5, v6 = sources["v4"] or {}, sources["v5"] or {}, sources["v6"] or {}
    v4_summary = v4.get("summary", {}) if isinstance(v4.get("summary"), dict) else {}
    v5_summary = v5.get("summary", {}) if isinstance(v5.get("summary"), dict) else {}
    dashboard = v6.get("dashboard", {}) if isinstance(v6.get("dashboard"), dict) else {}
    evidence = []
    for item in v5.get("evidence", []):
        if not isinstance(item, dict):
            continue
        evidence.append({
            "path": item.get("path"),
            "size_bytes": item.get("size_bytes"),
            "sha256": item.get("sha256"),
            "lifecycle": item.get("lifecycle"),
            "referenced_by_analyst_review": bool(item.get("referenced_by_analyst_review")),
        })
    cases = _case_register(sources["v2"] or {}, sources["v3"])
    queue = v6.get("task_queue", []) if isinstance(v6.get("task_queue"), list) else []
    return {
        "schema_version": 7,
        "engine": "HUNT AI Intelligence Engine V7",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "local_case_dossier",
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "source_status": status,
        "case_summary": {
            "candidate_cases": len(cases),
            "unreviewed": sum(x["analyst_review_status"] == "unreviewed" for x in cases),
            "in_review": sum(x["analyst_review_status"] == "in_review" for x in cases),
            "needs_more_evidence": sum(x["analyst_review_status"] == "needs_more_evidence" for x in cases),
            "analyst_validated_attestations": sum(x["analyst_review_status"] == "analyst_validated" for x in cases),
            "false_positive_dispositions": sum(x["analyst_review_status"] == "false_positive" for x in cases),
            "evidence_files": v5_summary.get("current_evidence_files"),
            "unreferenced_evidence_files": v5_summary.get("unreferenced_files"),
            "evidence_added_since_snapshot": v4_summary.get("added"),
            "evidence_changed_since_snapshot": v4_summary.get("changed"),
            "evidence_missing_since_snapshot": v4_summary.get("missing"),
            "open_dashboard_tasks": sum(
                1 for item in queue if isinstance(item, dict)
                and item.get("task_state") not in {"closed_by_analyst"}
            ),
            "exact_host_urls": dashboard.get("exact_host_urls"),
        },
        "cases": cases,
        "evidence_register": evidence,
        "analyst_task_queue": queue,
        "limitations": [
            "This dossier assembles existing local V1-V6 reports; it does not refresh or regenerate their source data.",
            "Candidate URLs and GF matches are leads, not proof of vulnerabilities; every case remains unconfirmed.",
            "Analyst review states and validation notes are operator-supplied attestations, not independently verified by HUNT.",
            "Evidence references indicate path associations only; hashes record content at snapshot time, not authorship or truth.",
            "Missing source reports or unavailable metrics are not evidence that a target is secure.",
            "No target requests, scanner execution, Ollama/provider calls, or model-controlled actions occur.",
            "Active testing still requires written authorization and existing deterministic approval gates.",
        ],
    }


def render_markdown_v7(report):
    lines = [
        "# HUNT AI Intelligence Engine V7 — Case Dossier", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        "- Mode: local case dossier",
        "- Target requests: **No**", "- Scanner execution: **No**", "- Model invocation: **No**",
        "", "## Source availability", "", "| Source | Status |", "|---|---|",
    ]
    lines.extend(f"| {key.upper()} | {value} |" for key, value in report["source_status"].items())
    lines.extend(["", "## Case summary", "", "| Metric | Value |", "|---|---:|"])
    lines.extend(f"| {key.replace('_', ' ')} | {value if value is not None else 'not available'} |"
                 for key, value in report["case_summary"].items())
    lines.extend(["", "## Case register", "",
                  "| Candidate ID | Priority | Analyst status | Disposition |",
                  "|---|---|---|---|"])
    for case in report["cases"]:
        lines.append(f"| `{case['candidate_id'] or 'not available'}` | {case['triage_priority']} | "
                     f"{case['analyst_review_status']} | {case['case_disposition']} |")
    if not report["cases"]:
        lines.append("| — | — | No cases available | — |")
    lines.extend(["", "## Evidence register", "",
                  "| Evidence path | Lifecycle | Analyst reference | SHA-256 |",
                  "|---|---|---|---|"])
    for item in report["evidence_register"]:
        lines.append(f"| `{item['path'] or 'not available'}` | {item['lifecycle'] or 'not available'} | "
                     f"{'yes' if item['referenced_by_analyst_review'] else 'no'} | "
                     f"`{item['sha256'] or 'not available'}` |")
    if not report["evidence_register"]:
        lines.append("| — | No evidence register available | — | — |")
    lines.extend(["", "## Analyst task queue", "",
                  "| Candidate ID | Priority | Task state |", "|---|---|---|"])
    for task in report["analyst_task_queue"]:
        if isinstance(task, dict):
            lines.append(f"| `{task.get('candidate_id') or 'not available'}` | "
                         f"{task.get('triage_priority', 'low')} | {task.get('task_state', 'not available')} |")
    if not report["analyst_task_queue"]:
        lines.append("| — | No tasks available | — |")
    lines.extend(["", "## Interpretation and safety limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v7(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-case-dossier-v7.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-case-dossier-v7.md": render_markdown_v7(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V7 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v7-", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
            os.replace(temporary, destination)
            written.append(destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return written
