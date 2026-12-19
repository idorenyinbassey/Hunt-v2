#!/usr/bin/env python3
"""HUNT AI V6: unified local analyst dashboard and deterministic task queue."""
import json
import os
import tempfile
from pathlib import Path
from intelligence import _report_directory

MAX_REPORT_BYTES = 5 * 1024 * 1024
SOURCES = {
    "v1": "hunt-ai-intelligence-v1.json",
    "v2": "hunt-ai-intelligence-v2.json",
    "v3": "hunt-ai-validation-v3.json",
    "v4": "hunt-ai-evidence-v4-manifest.json",
    "v5": "hunt-ai-evidence-lifecycle-v5.json",
}


def _load_source(directory, key, label, hostname):
    path = directory / SOURCES[key]
    if path.is_symlink():
        raise ValueError(f"{key.upper()} source report is a symlink.")
    if not path.exists():
        return None, "not_available"
    if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError(f"{key.upper()} source report is unsafe or exceeds 5 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{key.upper()} source report is invalid JSON.") from exc
    if not isinstance(data, dict) or data.get("target") != hostname or data.get("workspace") != label:
        raise ValueError(f"{key.upper()} source report has invalid workspace/target binding.")
    expected = {"v1": 1, "v2": 2, "v3": 3, "v4": 4, "v5": 5}[key]
    if data.get("schema_version") != expected:
        raise ValueError(f"{key.upper()} source report has an unsupported schema.")
    return data, "available"


def _task_queue(v2, v3):
    if not v2 or not isinstance(v2.get("triage"), dict):
        return [], {"high": 0, "medium": 0, "low": 0}, "v2_report_unavailable"
    review_by_id = {}
    if v3 and isinstance(v3.get("leads"), list):
        review_by_id = {
            item.get("candidate_id"): item
            for item in v3["leads"] if isinstance(item, dict) and item.get("candidate_id")
        }
    rank = {"high": 0, "medium": 1, "low": 2}
    tasks = []
    for lead in v2["triage"].get("leads", []):
        if not isinstance(lead, dict):
            continue
        candidate_id = None
        review = None
        if v3:
            for item in v3.get("leads", []):
                if (isinstance(item, dict)
                        and item.get("candidate_url") == lead.get("candidate_url")
                        and item.get("evidence_sources") == lead.get("evidence_sources")):
                    review = item
                    candidate_id = item.get("candidate_id")
                    break
        status = review.get("review_status", "unreviewed") if review else "unreviewed"
        if status == "false_positive":
            action, state = "No further review queued; analyst marked false positive.", "closed_by_analyst"
        elif status == "analyst_validated":
            action, state = "Peer-review the analyst attestation and referenced evidence; HUNT does not independently confirm it.", "peer_review"
        elif status == "needs_more_evidence":
            action, state = "Collect and reference additional local evidence; do not infer exploitability.", "gather_evidence"
        elif status == "in_review":
            action, state = "Continue manual review and record the next analyst decision.", "continue_review"
        else:
            action, state = "Manually assess the unvalidated lead within written authorization.", "review_candidate"
        priority = lead.get("triage_priority", "low")
        if priority not in rank:
            priority = "low"
        tasks.append({
            "candidate_id": candidate_id,
            "candidate_url": lead.get("candidate_url"),
            "evidence_sources": lead.get("evidence_sources", []),
            "triage_priority": priority,
            "triage_score": lead.get("triage_score"),
            "review_status": status,
            "task_state": state,
            "recommended_action": action,
            "vulnerability_status": "unconfirmed",
        })
    tasks.sort(key=lambda item: (rank[item["triage_priority"]], str(item["candidate_id"] or item["candidate_url"])))
    counts = {name: sum(1 for task in tasks if task["triage_priority"] == name)
              for name in ("high", "medium", "low")}
    return tasks, counts, "available"


def _timeline(v3, v4):
    events = []
    if v4 and isinstance(v4.get("created_at"), str):
        events.append({"timestamp": v4["created_at"], "event_type": "evidence_integrity_snapshot",
                       "description": "V4 local SHA-256 evidence snapshot recorded."})
    if v3:
        for item in v3.get("history", []):
            if not isinstance(item, dict) or not isinstance(item.get("timestamp"), str):
                continue
            events.append({
                "timestamp": item["timestamp"], "event_type": "analyst_review",
                "candidate_id": item.get("candidate_id"), "status": item.get("status"),
                "reviewer": item.get("reviewer"),
                "description": "Analyst-supplied review event; not independently verified.",
            })
    events.sort(key=lambda item: item["timestamp"])
    return events


def build_report_v6(root, label, hostname):
    directory = _report_directory(Path(root).resolve(), label)
    sources, source_status = {}, {}
    for key in SOURCES:
        sources[key], source_status[key] = _load_source(directory, key, label, hostname)
    tasks, priority_counts, queue_status = _task_queue(sources["v2"], sources["v3"])
    timeline = _timeline(sources["v3"], sources["v4"])
    v1 = sources["v1"] or {}
    v2 = sources["v2"] or {}
    v3 = sources["v3"] or {}
    v4 = sources["v4"] or {}
    v5 = sources["v5"] or {}
    v1_evidence = v1.get("evidence", {}) if isinstance(v1.get("evidence"), dict) else {}
    v2_quality = v2.get("evidence_quality", {}) if isinstance(v2.get("evidence_quality"), dict) else {}
    v5_summary = v5.get("summary", {}) if isinstance(v5.get("summary"), dict) else {}
    v4_summary = v4.get("summary", {}) if isinstance(v4.get("summary"), dict) else {}
    return {
        "schema_version": 6, "engine": "HUNT AI Intelligence Engine V6",
        "target": hostname, "workspace": label,
        "analysis_mode": "local_unified_analyst_dashboard",
        "target_requests": False, "scanner_execution": False, "model_invoked": False,
        "source_status": source_status,
        "dashboard": {
            "exact_host_urls": v1_evidence.get("exact_host_url_count"),
            "unique_exact_host_candidates": v2_quality.get("unique_exact_host_candidates"),
            "cross_category_correlations": v2_quality.get("cross_category_correlations"),
            "analyst_review_events": v3.get("ledger_event_count"),
            "current_evidence_files": v5_summary.get("current_evidence_files"),
            "unreferenced_evidence_files": v5_summary.get("unreferenced_files"),
            "evidence_added_since_snapshot": v4_summary.get("added"),
            "evidence_changed_since_snapshot": v4_summary.get("changed"),
            "evidence_missing_since_snapshot": v4_summary.get("missing"),
        },
        "task_queue_status": queue_status, "task_priority_counts": priority_counts,
        "task_queue": tasks, "timeline": timeline,
        "limitations": [
            "The dashboard reads existing local V1-V5 JSON reports; it does not regenerate or silently refresh them.",
            "Task priority is inherited from V2 evidence-review heuristics, not vulnerability severity or exploit probability.",
            "GF matches remain unvalidated leads. Analyst validation is an analyst attestation, not independent confirmation by HUNT.",
            "Timeline entries are only events present in the V3 ledger and V4 snapshot; missing events are not inferred.",
            "Missing source reports are reported as unavailable, not as evidence of security.",
            "No target requests, scanner execution, Ollama/provider calls, or execution-plan changes occur.",
            "Any active testing still requires written authorization and existing explicit deterministic approval gates.",
        ],
    }


def render_markdown_v6(report):
    lines = [
        "# HUNT AI Intelligence Engine V6", "",
        f"- Target: `{report['target']}`", f"- Workspace: `{report['workspace']}`",
        "- Mode: local unified analyst dashboard",
        "- Target requests: **No**", "- Scanner execution: **No**", "- Model invocation: **No**",
        "", "## Source availability", "", "| Engine | Source report | Status |", "|---|---|---|",
    ]
    for key, filename in SOURCES.items():
        lines.append(f"| {key.upper()} | `{filename}` | {report['source_status'][key]} |")
    lines.extend(["", "## Dashboard", "", "| Metric | Value |", "|---|---:|"])
    for key, value in report["dashboard"].items():
        lines.append(f"| {key.replace('_', ' ')} | {value if value is not None else 'not available'} |")
    lines.extend(["", "## Analyst task queue", "",
                  "| Priority | Candidate ID | Review status | Task |",
                  "|---|---|---|---|"])
    for task in report["task_queue"]:
        cid = task["candidate_id"] or "not available"
        lines.append(f"| {task['triage_priority']} | `{cid}` | {task['review_status']} | {task['task_state']} |")
    if not report["task_queue"]:
        lines.append("| — | — | — | No task queue available or no current leads |")
    lines.extend(["", "## Evidence and analyst timeline", "",
                  "| Timestamp | Event | Status | Reviewer |", "|---|---|---|---|"])
    for event in report["timeline"]:
        lines.append(f"| {event['timestamp']} | {event['event_type']} | {event.get('status', '—')} | {event.get('reviewer', '—')} |")
    if not report["timeline"]:
        lines.append("| — | No recorded events | — | — |")
    lines.extend(["", "## Interpretation and safety limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v6(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-dashboard-v6.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-dashboard-v6.md": render_markdown_v6(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V6 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v6-", dir=str(directory))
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
