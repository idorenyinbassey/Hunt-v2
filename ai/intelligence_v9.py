#!/usr/bin/env python3
"""HUNT AI V9: deterministic assessment readiness and source-consistency review."""
import json
import os
import tempfile
from pathlib import Path
from intelligence import _report_directory
from workspace_v8 import build_workspace_detail

MAX_SOURCE_BYTES = 5 * 1024 * 1024
SOURCES = {
    "v1": ("hunt-ai-intelligence-v1.json", 1),
    "v2": ("hunt-ai-intelligence-v2.json", 2),
    "v3": ("hunt-ai-validation-v3.json", 3),
    "v4": ("hunt-ai-evidence-v4-manifest.json", 4),
    "v5": ("hunt-ai-evidence-lifecycle-v5.json", 5),
    "v6": ("hunt-ai-dashboard-v6.json", 6),
    "v7": ("hunt-ai-case-dossier-v7.json", 7),
}


def _load_source(directory, key, label, hostname):
    filename, version = SOURCES[key]
    path = directory / filename
    if path.is_symlink():
        return None, "unsafe_symlink"
    if not path.exists():
        return None, "not_available"
    if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
        return None, "invalid_or_over_size"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, "invalid_json"
    if (not isinstance(data, dict) or data.get("schema_version") != version
            or data.get("target") != hostname or data.get("workspace") != label):
        return None, "binding_or_schema_mismatch"
    return data, "available"


def build_report_v9(root, label, hostname):
    root = Path(root).resolve()
    directory = _report_directory(root, label)
    sources, status = {}, {}
    for key in SOURCES:
        sources[key], status[key] = _load_source(directory, key, label, hostname)

    # V8 is read afresh from local files; only aggregate values enter this report.
    workspace = build_workspace_detail(root, label, hostname)
    recon = workspace.get("recon_files", {})
    urls = recon.get("urls.txt", {})
    exact_urls = urls.get("exact_selected_host_urls")
    exact_queries = urls.get("exact_selected_host_query_urls")

    v2 = sources["v2"] or {}
    v3 = sources["v3"] or {}
    v4 = sources["v4"] or {}
    v5 = sources["v5"] or {}
    v6 = sources["v6"] or {}
    v7 = sources["v7"] or {}
    triage = v2.get("triage", {}) if isinstance(v2.get("triage"), dict) else {}
    leads = triage.get("leads", []) if isinstance(triage.get("leads"), list) else []
    reviews = v3.get("leads", []) if isinstance(v3.get("leads"), list) else []
    review_counts = {name: 0 for name in
                     ("unreviewed", "in_review", "needs_more_evidence",
                      "false_positive", "analyst_validated")}
    for item in reviews:
        if isinstance(item, dict):
            state = item.get("review_status", "unreviewed")
            if state in review_counts:
                review_counts[state] += 1
    v4_summary = v4.get("summary", {}) if isinstance(v4.get("summary"), dict) else {}
    v5_summary = v5.get("summary", {}) if isinstance(v5.get("summary"), dict) else {}
    v6_queue = v6.get("task_queue", []) if isinstance(v6.get("task_queue"), list) else []
    v7_summary = v7.get("case_summary", {}) if isinstance(v7.get("case_summary"), dict) else {}

    integrity_blockers = [key for key, value in status.items()
                          if value not in {"available", "not_available"}]
    missing = [key for key, value in status.items() if value == "not_available"]
    next_steps = []
    if integrity_blockers:
        next_steps.append("Resolve invalid or cross-bound source reports before relying on the dossier.")
    if status["v1"] == "not_available":
        next_steps.append("Generate V1 with: bash ai/hunt-ai.sh analyze <label> <host>")
    if status["v2"] == "not_available":
        next_steps.append("Generate V2 with: bash ai/hunt-ai.sh analyze-v2 <label> <host>")
    if status["v3"] == "not_available":
        next_steps.append("Generate V3 with: bash ai/hunt-ai.sh review-v3 <label> <host>")
    if status["v4"] == "not_available":
        next_steps.append("Create a local evidence snapshot with: bash ai/hunt-ai.sh evidence-v4 <label> <host>")
    if status["v5"] == "not_available":
        next_steps.append("Generate the evidence lifecycle report with: bash ai/hunt-ai.sh evidence-v5 <label> <host>")
    if status["v6"] == "not_available":
        next_steps.append("Generate the dashboard with: bash ai/hunt-ai.sh dashboard-v6 <label> <host>")
    if status["v7"] == "not_available":
        next_steps.append("Generate the case dossier with: bash ai/hunt-ai.sh case-dossier-v7 <label> <host>")
    if exact_urls == 0:
        next_steps.append("No exact-host URLs are currently inventoried in urls.txt; review recon coverage before drawing conclusions.")
    if v4_summary.get("changed", 0) or v4_summary.get("missing", 0):
        next_steps.append("Review changed or missing evidence against retained originals before using prior analyst conclusions.")
    if v5_summary.get("unreferenced_files", 0):
        next_steps.append("Review unreferenced evidence and link relevant material through the analyst review workflow.")
    if review_counts["unreviewed"] or review_counts["needs_more_evidence"]:
        next_steps.append("Continue manual review of unreviewed candidates and collect additional evidence where needed.")
    if not next_steps:
        next_steps.append("Review the consolidated metrics and limitations; no automated testing is initiated.")

    if integrity_blockers:
        workflow_state = "source_integrity_blocked"
    elif missing:
        workflow_state = "incomplete_local_records"
    elif review_counts["unreviewed"] or review_counts["needs_more_evidence"] or v4_summary.get("changed", 0) or v4_summary.get("missing", 0):
        workflow_state = "analyst_review_required"
    else:
        workflow_state = "records_available_for_manual_assessment"

    return {
        "schema_version": 9,
        "engine": "HUNT AI Intelligence Engine V9",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "local_assessment_readiness",
        "workflow_state": workflow_state,
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "source_status": status,
        "source_integrity_blockers": integrity_blockers,
        "workspace_context": {
            "recon_file_count": len(recon),
            "available_recon_files": sum(1 for item in recon.values()
                                         if isinstance(item, dict) and item.get("status") == "available"),
            "urls_file_status": urls.get("status", "not_available"),
            "exact_host_urls": exact_urls,
            "exact_host_query_urls": exact_queries,
            "host_bound_session_count": sum(
                1 for item in workspace.get("session_inventory", [])
                if isinstance(item, dict) and isinstance(item.get("metadata"), dict)
                and item["metadata"].get("host") == hostname
            ),
        },
        "analyst_context": {
            "candidate_count": len(leads),
            "review_counts": review_counts,
            "evidence_changed_since_snapshot": v4_summary.get("changed"),
            "evidence_missing_since_snapshot": v4_summary.get("missing"),
            "unreferenced_evidence_files": v5_summary.get("unreferenced_files"),
            "open_dashboard_tasks": sum(
                1 for item in v6_queue if isinstance(item, dict)
                and item.get("task_state") != "closed_by_analyst"
            ),
            "dossier_case_count": v7_summary.get("candidate_cases"),
        },
        "next_steps": next_steps,
        "limitations": [
            "This is a local record-readiness assessment, not a security assessment or authorization decision.",
            "Missing reports mean the workflow record is incomplete; they do not mean the target is secure.",
            "A report marked available passed basic JSON, schema-version, workspace, and hostname binding checks only.",
            "File timestamps, hashes, analyst notes, and review statuses do not prove evidence authenticity or vulnerability exploitability.",
            "Candidate URLs and GF matches remain unvalidated leads; analyst validation is an operator attestation.",
            "Session metadata is not decrypted and cannot establish session validity.",
            "No target requests, scanner execution, Ollama/provider calls, or model-controlled actions occur.",
            "Written authorization and existing deterministic scope, STOP, module, and approval gates remain mandatory for active testing.",
        ],
    }


def render_markdown_v9(report):
    lines = [
        "# HUNT AI Intelligence Engine V9 — Assessment Readiness", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        f"- Workflow state: **{report['workflow_state']}**",
        "- Authorization: **not assessed**",
        "- Active testing permitted by this report: **No**",
        "- Target requests: **No**", "- Scanner execution: **No**", "- Model invoked: **No**",
        "", "## Source report integrity", "", "| Source | Status |", "|---|---|",
    ]
    lines.extend(f"| {key.upper()} | {value} |" for key, value in report["source_status"].items())
    lines.extend(["", "## Local workspace context", "", "| Metric | Value |", "|---|---:|"])
    lines.extend(f"| {key.replace('_', ' ')} | {value if value is not None else 'not available'} |"
                 for key, value in report["workspace_context"].items())
    lines.extend(["", "## Analyst context", "", "| Metric | Value |", "|---|---:|"])
    for key, value in report["analyst_context"].items():
        if key == "review_counts":
            for state, count in value.items():
                lines.append(f"| reviews: {state.replace('_', ' ')} | {count} |")
        else:
            lines.append(f"| {key.replace('_', ' ')} | {value if value is not None else 'not available'} |")
    lines.extend(["", "## Recommended next steps", ""])
    lines.extend(f"{index}. {item}" for index, item in enumerate(report["next_steps"], 1))
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v9(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-assessment-readiness-v9.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-assessment-readiness-v9.md": render_markdown_v9(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V9 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v9-", dir=str(directory))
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
