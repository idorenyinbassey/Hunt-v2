#!/usr/bin/env python3
"""HUNT AI V11: deterministic, advisory assessment planning from V10 workflow records."""
import json
import os
import re
import tempfile
from pathlib import Path
from intelligence import _report_directory

MAX_SOURCE_BYTES = 5 * 1024 * 1024
WORKFLOW_STATES = {
    "source_integrity_blocked", "incomplete_local_records",
    "analyst_work_required", "analyst_work_in_progress",
    "records_ready_for_manual_review",
}
TASK_STATES = {
    "awaiting_review", "in_progress", "evidence_required",
    "peer_review", "closed_false_positive",
}


def _load_v10(directory, label, hostname):
    path = directory / "hunt-ai-analyst-workflow-v10.json"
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
    if (not isinstance(data, dict) or data.get("schema_version") != 10
            or data.get("target") != hostname or data.get("workspace") != label):
        return None, "binding_or_schema_mismatch"
    if (data.get("workflow_state") not in WORKFLOW_STATES
            or data.get("authorization_status") != "not_assessed"
            or data.get("active_testing_permitted") is not False
            or data.get("target_requests") is not False
            or data.get("scanner_execution") is not False
            or data.get("model_invoked") is not False
            or not isinstance(data.get("summary"), dict)
            or not isinstance(data.get("tasks"), list)
            or not isinstance(data.get("source_status"), dict)):
        return None, "invalid_nested_structure"
    for task in data["tasks"]:
        if (not isinstance(task, dict)
                or task.get("workflow_state") not in TASK_STATES
                or task.get("vulnerability_status") != "unconfirmed"
                or task.get("triage_priority") not in {"high", "medium", "low"}
                or (task.get("candidate_id") is not None
                    and (not isinstance(task.get("candidate_id"), str)
                         or not re.fullmatch(r"[a-f0-9]{16}", task["candidate_id"])))):
            return None, "invalid_nested_structure"
    return data, "available"


def _add(items, key, title, reason, candidate_id=None, priority="normal"):
    items.append({
        "task_id": key,
        "title": title,
        "reason": reason,
        "candidate_id": candidate_id,
        "priority": priority,
        "execution_mode": "manual_analyst",
        "completion_requires_analyst": True,
    })


def build_report_v11(root, label, hostname):
    """Create a non-executable assessment work plan from the V10 local workflow."""
    root = Path(root).resolve()
    directory = _report_directory(root, label)
    source, source_status = _load_v10(directory, label, hostname)
    tasks = []
    blockers = []
    if source_status != "available":
        blockers.append(source_status)
        _add(tasks, "repair_v10_source", "Repair or generate the V10 analyst workflow record",
             "V11 cannot plan from a missing, unsafe, malformed, or cross-bound V10 source.",
             priority="critical")
        workflow_state = "planning_blocked"
    else:
        state = source["workflow_state"]
        summary = source["summary"]
        if state == "source_integrity_blocked":
            blockers.append("v10_source_integrity_blocked")
            _add(tasks, "resolve_source_integrity", "Resolve upstream source integrity blockers",
                 "V10 reports unsafe, malformed, or cross-bound upstream records.", priority="critical")
            workflow_state = "planning_blocked"
        elif state == "incomplete_local_records":
            _add(tasks, "complete_local_records", "Complete missing local assessment records",
                 "V10 reports one or more required V1-V9 records as unavailable.", priority="high")
            workflow_state = "prerequisites_required"
        else:
            counts = summary.get("review_state_counts", {})
            metric_names = ("evidence_changed_since_snapshot",
                            "evidence_missing_since_snapshot",
                            "unreferenced_evidence_files", "open_dashboard_tasks")
            if (not isinstance(counts, dict) or any(
                not isinstance(counts.get(name), int)
                or isinstance(counts.get(name), bool) or counts.get(name) < 0
                for name in TASK_STATES
            ) or any(
                not isinstance(summary.get(name), int)
                or isinstance(summary.get(name), bool) or summary.get(name) < 0
                for name in metric_names
            )):
                blockers.append("invalid_v10_summary")
                _add(tasks, "repair_v10_summary", "Repair the V10 workflow summary",
                     "The V10 review-state counts are malformed.", priority="critical")
                workflow_state = "planning_blocked"
            else:
                for task in source["tasks"]:
                    status = task["workflow_state"]
                    cid = task.get("candidate_id")
                    if status == "awaiting_review":
                        _add(tasks, "review_" + (cid or "unlinked"),
                             "Manually review an unvalidated candidate",
                             "Inspect retained evidence within the written authorization boundary; record the analyst decision in V3.",
                             cid, "high" if task.get("triage_priority") == "high" else "normal")
                    elif status == "in_progress":
                        _add(tasks, "continue_" + (cid or "unlinked"),
                             "Continue the analyst's candidate review",
                             "Complete the manual review and record its next disposition in V3.", cid)
                    elif status == "evidence_required":
                        _add(tasks, "evidence_" + (cid or "unlinked"),
                             "Collect additional local evidence",
                             "The V3 review requests more evidence; retain and reference relevant material without exposing secrets.", cid, "high")
                    elif status == "peer_review":
                        _add(tasks, "peer_" + (cid or "unlinked"),
                             "Arrange independent peer review",
                             "Review the analyst attestation and referenced evidence; do not treat the attestation as independent confirmation.", cid)
                if summary.get("evidence_changed_since_snapshot", 0) or summary.get("evidence_missing_since_snapshot", 0):
                    _add(tasks, "reconcile_evidence", "Reconcile changed or missing evidence",
                         "Compare local evidence with retained originals before relying on earlier analyst conclusions.", priority="high")
                if summary.get("unreferenced_evidence_files", 0):
                    _add(tasks, "link_unreferenced_evidence", "Review unreferenced evidence files",
                         "Determine whether relevant retained evidence should be linked to an analyst review.")
                if summary.get("open_dashboard_tasks", 0):
                    _add(tasks, "review_dashboard_tasks", "Review outstanding dashboard tasks",
                         "Inspect V6 task records and close or update them only through their owning workflow.")
                _add(tasks, "final_manual_review", "Perform final manual assessment review",
                     "Review the plan, source limitations, evidence quality, and authorization independently.")
                workflow_state = "analyst_plan_ready" if tasks else "no_work_items"
    return {
        "schema_version": 11,
        "engine": "HUNT AI Intelligence Engine V11",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "read_only_advisory_assessment_planning",
        "workflow_state": workflow_state,
        "source_v10_status": source_status,
        "source_v10_workflow_state": source.get("workflow_state") if source else None,
        "planning_blockers": blockers,
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "plan_is_executable": False,
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "summary": {"planned_tasks": len(tasks),
                    "manual_analyst_tasks": len(tasks),
                    "critical_tasks": sum(1 for item in tasks if item["priority"] == "critical"),
                    "high_priority_tasks": sum(1 for item in tasks if item["priority"] == "high")},
        "tasks": tasks,
        "limitations": [
            "V11 is an advisory work plan, not an execution plan; it cannot launch tools or target requests.",
            "V11 reads only the V10 local report and does not modify V1-V10 records.",
            "Candidate leads remain unconfirmed; triage priority is not vulnerability severity.",
            "Authorization is not assessed. Written authorization is required for any active testing.",
            "Only the operator can perform, verify, and record manual assessment work.",
            "Existing deterministic scope, STOP, module allowlists, and explicit approval gates remain mandatory.",
        ],
    }


def render_markdown_v11(report):
    lines = [
        "# HUNT AI Intelligence Engine V11 — Advisory Assessment Plan", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        f"- Workflow state: **{report['workflow_state']}**",
        f"- V10 source: **{report['source_v10_status']}**",
        f"- Authorization: **{report['authorization_status']}**",
        "- Active testing permitted: **No**",
        "- Executable plan: **No**",
        "- Target requests / scanner execution / model invocation: **None**",
        "", "## Planned analyst tasks", "",
        "| Task | Priority | Candidate | Mode |", "|---|---|---|---|",
    ]
    for task in report["tasks"]:
        lines.append(f"| {task['title']} | {task['priority']} | {task['candidate_id'] or '—'} | Manual analyst |")
        lines.append(f"  - {task['reason']}")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v11(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-assessment-plan-v11.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-assessment-plan-v11.md": render_markdown_v11(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V11 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v11-", dir=str(directory))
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
