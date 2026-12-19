#!/usr/bin/env python3
"""HUNT AI V10: deterministic, read-only orchestration of local analyst records."""
import json
import os
import re
import tempfile
from pathlib import Path
from intelligence import _report_directory

MAX_SOURCE_BYTES = 5 *  1024 * 1024
SOURCE_FILES = {
    "v1": ("hunt-ai-intelligence-v1.json", 1),
    "v2": ("hunt-ai-intelligence-v2.json", 2),
    "v3": ("hunt-ai-validation-v3.json", 3),
    "v4": ("hunt-ai-evidence-v4-manifest.json", 4),
    "v5": ("hunt-ai-evidence-lifecycle-v5.json", 5),
    "v6": ("hunt-ai-dashboard-v6.json", 6),
    "v7": ("hunt-ai-case-dossier-v7.json", 7),
    "v9": ("hunt-ai-assessment-readiness-v9.json", 9),
}
REVIEW_STATES = {"unreviewed", "in_review", "needs_more_evidence",
                 "false_positive", "analyst_validated"}


def _load_source(directory, key, label, hostname):
    filename, version = SOURCE_FILES[key]
    path = directory / filename
    if path.is_symlink():
        return None, "unsafe_symlink"
    if not path.exists():
        return None, "not_available"
    try:
        if not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
            return None, "invalid_or_over_size"
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, "invalid_json"
    if (not isinstance(data, dict) or data.get("schema_version") != version
            or data.get("target") != hostname or data.get("workspace") != label):
        return None, "binding_or_schema_mismatch"
    return data, "available"


def _object(data, key):
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def _list(data, key):
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, list) else []


def _safe_count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _candidate_tasks(v2, v3):
    leads = _list(_object(v2, "triage"), "leads")
    reviews = _list(v3, "leads")
    review_index = {}
    for item in reviews:
        if not isinstance(item, dict):
            continue
        cid = item.get("candidate_id")
        if isinstance(cid, str) and cid:
            review_index[("id", cid)] = item
        url = item.get("candidate_url")
        sources = item.get("evidence_sources")
        if isinstance(url, str) and isinstance(sources, list):
            review_index[("candidate", url, tuple(sources))] = item

    tasks = []
    priority_rank = {"high": 0, "medium": 1, "low": 2}
    for lead in leads:
        if not isinstance(lead, dict):
            continue
        url = lead.get("candidate_url")
        sources = lead.get("evidence_sources")
        if not isinstance(url, str) or not isinstance(sources, list):
            continue
        review = None
        candidate_id = None
        for item in reviews:
            if (isinstance(item, dict) and item.get("candidate_url") == url
                    and item.get("evidence_sources") == sources):
                review = item
                candidate_id = item.get("candidate_id")
                break
        state = review.get("review_status", "unreviewed") if review else "unreviewed"
        if state not in REVIEW_STATES:
            state = "unreviewed"
        priority = lead.get("triage_priority", "low")
        if priority not in priority_rank:
            priority = "low"
        if state == "false_positive":
            workflow_state, action = "closed_false_positive", "No further candidate review queued; retain the analyst disposition."
        elif state == "analyst_validated":
            workflow_state, action = "peer_review", "Arrange independent peer review of the analyst attestation and referenced evidence."
        elif state == "needs_more_evidence":
            workflow_state, action = "evidence_required", "Collect additional local evidence and record a new analyst review event."
        elif state == "in_review":
            workflow_state, action = "in_progress", "Continue manual review and record the next analyst decision."
        else:
            workflow_state, action = "awaiting_review", "Manually review this unvalidated lead within written authorization."
        tasks.append({
            "candidate_id": candidate_id,
            "evidence_sources": sorted(x for x in sources if isinstance(x, str)),
            "triage_priority": priority,
            "triage_score": _safe_count(lead.get("triage_score")),
            "review_status": state,
            "workflow_state": workflow_state,
            "recommended_action": action,
            "vulnerability_status": "unconfirmed",
        })
    tasks.sort(key=lambda task: (
        priority_rank[task["triage_priority"]],
        str(task["candidate_id"] or ""),
        task["workflow_state"],
    ))
    return tasks


def build_report_v10(root, label, hostname):
    """Read and coordinate V1-V9 records without modifying any source report."""
    root = Path(root).resolve()
    directory = _report_directory(root, label)
    sources, status = {}, {}
    for key in SOURCE_FILES:
        sources[key], status[key] = _load_source(directory, key, label, hostname)

    # Deep shape checks on fields that V10 actually consumes. Fail closed rather
    # than treating malformed nested data as an empty/clean assessment.
    shape_errors = []
    required_shapes = {
        "v2": (("triage", dict),),
        "v3": (("leads", list), ("history", list)),
        "v4": (("summary", dict), ("files", list)),
        "v5": (("summary", dict), ("evidence", list)),
        "v6": (("task_queue", list),),
        "v7": (("case_summary", dict), ("cases", list)),
        "v9": (("source_status", dict),),
    }
    v2_source = sources.get("v2")
    if v2_source is not None:
        leads = _list(_object(v2_source, "triage"), "leads")
        for lead in leads:
            if (not isinstance(lead, dict)
                    or not isinstance(lead.get("candidate_url"), str)
                    or not isinstance(lead.get("evidence_sources"), list)
                    or not all(isinstance(item, str) for item in lead.get("evidence_sources", []))
                    or lead.get("triage_priority") not in {"high", "medium", "low"}):
                status["v2"] = "invalid_nested_structure"
                sources["v2"] = None
                shape_errors.append("v2")
                break
    v3_source = sources.get("v3")
    if v3_source is not None:
        for lead in _list(v3_source, "leads"):
            if (not isinstance(lead, dict)
                    or not isinstance(lead.get("candidate_id"), str)
                    or not re.fullmatch(r"[a-f0-9]{16}", lead["candidate_id"])
                    or not isinstance(lead.get("candidate_url"), str)
                    or not isinstance(lead.get("evidence_sources"), list)
                    or not all(isinstance(item, str) for item in lead.get("evidence_sources", []))
                    or lead.get("review_status") not in REVIEW_STATES):
                status["v3"] = "invalid_nested_structure"
                sources["v3"] = None
                shape_errors.append("v3")
                break
    for key, fields in required_shapes.items():
        source = sources.get(key)
        if source is None:
            continue
        for field, expected in fields:
            if not isinstance(source.get(field), expected):
                status[key] = "invalid_nested_structure"
                sources[key] = None
                shape_errors.append(key)
                break

    blockers = sorted(key for key, value in status.items()
                      if value not in {"available", "not_available"})
    missing = sorted(key for key, value in status.items() if value == "not_available")
    v2, v3, v4, v5, v6, v7, v9 = (
        sources.get(key) or {} for key in ("v2", "v3", "v4", "v5", "v6", "v7", "v9")
    )
    tasks = _candidate_tasks(v2, v3) if sources.get("v2") and sources.get("v3") else []
    counts = {state: sum(1 for task in tasks if task["workflow_state"] == state)
              for state in ("awaiting_review", "in_progress", "evidence_required",
                            "peer_review", "closed_false_positive")}
    v4_summary = _object(v4, "summary")
    v5_summary = _object(v5, "summary")
    changed = _safe_count(v4_summary.get("changed")) or 0
    missing_evidence = _safe_count(v4_summary.get("missing")) or 0
    unreferenced = _safe_count(v5_summary.get("unreferenced_files")) or 0
    v6_tasks = _list(v6, "task_queue")
    v7_summary = _object(v7, "case_summary")
    v9_state = v9.get("workflow_state") if isinstance(v9, dict) else None

    if blockers:
        workflow_state = "source_integrity_blocked"
    elif missing:
        workflow_state = "incomplete_local_records"
    elif (counts["awaiting_review"] or counts["evidence_required"] or
          counts["peer_review"] or changed or missing_evidence or unreferenced):
        workflow_state = "analyst_work_required"
    elif counts["in_progress"]:
        workflow_state = "analyst_work_in_progress"
    else:
        workflow_state = "records_ready_for_manual_review"

    next_steps = []
    if blockers:
        next_steps.append("Resolve malformed, unsafe, or cross-bound source records before relying on this workflow.")
    if missing:
        next_steps.append("Generate missing source reports using their existing V1-V9 commands; V10 will not regenerate them.")
    if counts["awaiting_review"]:
        next_steps.append("Review unreviewed candidates and record decisions through the V3 analyst review workflow.")
    if counts["evidence_required"]:
        next_steps.append("Collect additional local evidence for cases marked evidence_required.")
    if counts["peer_review"]:
        next_steps.append("Arrange independent peer review; analyst validation remains an operator attestation.")
    if changed or missing_evidence:
        next_steps.append("Reconcile changed or missing evidence against retained originals before relying on prior conclusions.")
    if unreferenced:
        next_steps.append("Review evidence files without analyst references and link relevant material where appropriate.")
    if not next_steps:
        next_steps.append("Review the workflow summary and limitations; no automated testing is initiated.")

    return {
        "schema_version": 10,
        "engine": "HUNT AI Intelligence Engine V10",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "read_only_local_analyst_workflow_orchestration",
        "workflow_state": workflow_state,
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "source_status": status,
        "source_integrity_blockers": blockers,
        "nested_shape_errors": sorted(set(shape_errors)),
        "upstream_v9_workflow_state": v9_state,
        "summary": {
            "candidate_tasks": len(tasks),
            "review_state_counts": counts,
            "open_dashboard_tasks": sum(
                1 for item in v6_tasks if isinstance(item, dict)
                and item.get("task_state") != "closed_by_analyst"
            ),
            "dossier_case_count": _safe_count(v7_summary.get("candidate_cases")),
            "evidence_changed_since_snapshot": changed,
            "evidence_missing_since_snapshot": missing_evidence,
            "unreferenced_evidence_files": unreferenced,
        },
        "tasks": tasks,
        "next_steps": next_steps,
        "limitations": [
            "V10 coordinates existing local reports; source reports remain the source of truth.",
            "V10 does not regenerate or modify V1-V9 reports, the V3 review ledger, or V4/V5 evidence records.",
            "Only required top-level nested structures are validated for fields consumed by V10; source reports are not independently authenticated.",
            "Candidate priority is inherited from V2 triage and is not vulnerability severity or exploit probability.",
            "All candidate vulnerability statuses remain unconfirmed; analyst validation is an operator attestation.",
            "Authorization is not assessed. Written authorization and deterministic scope, STOP, module, and explicit approval gates remain mandatory.",
            "No target requests, scanner execution, Ollama/provider calls, plan creation, or model-controlled actions occur.",
        ],
    }


def render_markdown_v10(report):
    lines = [
        "# HUNT AI Intelligence Engine V10 — Analyst Workflow",
        "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        f"- Workflow state: **{report['workflow_state']}**",
        "- Authorization: **not assessed**",
        "- Active testing permitted by this report: **No**",
        "- Target requests: **No**",
        "- Scanner execution: **No**",
        "- Model invoked: **No**",
        "",
        "## Source status",
        "",
        "| Source | Status |",
        "|---|---|",
    ]
    lines.extend(f"| {key.upper()} | {value} |" for key, value in report["source_status"].items())
    lines.extend(["", "## Workflow summary", "", "| Metric | Count |", "|---|---:|"])
    lines.extend(f"| {key.replace('_', ' ')} | {value if value is not None else 'not available'} |"
                 for key, value in report["summary"].items() if key != "review_state_counts")
    lines.extend(["", "## Review states", "", "| State | Tasks |", "|---|---:|"])
    lines.extend(f"| {key} | {value} |" for key, value in report["summary"]["review_state_counts"].items())
    lines.extend(["", "## Analyst task queue", "",
                  "| Candidate ID | Priority | Review | Workflow state |",
                  "|---|---|---|---|"])
    for task in report["tasks"]:
        lines.append(
            f"| {task['candidate_id'] or 'unlinked'} | {task['triage_priority']} | "
            f"{task['review_status']} | {task['workflow_state']} |"
        )
    lines.extend(["", "## Recommended next steps", ""])
    lines.extend(f"{index}. {item}" for index, item in enumerate(report["next_steps"], 1))
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v10(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-analyst-workflow-v10.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-analyst-workflow-v10.md": render_markdown_v10(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V10 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v10-", dir=str(directory))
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
