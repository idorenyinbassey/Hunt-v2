#!/usr/bin/env python3
"""HUNT AI V12: deterministic, non-executable execution preflight and approval packet."""
import json
import os
import tempfile
from pathlib import Path
from intelligence import _report_directory

MAX_SOURCE_BYTES = 5 * 1024 * 1024
ALLOWED_MODULES = {"xsstrike", "dalfox", "sstimap"}


def _load_v11(directory, label, hostname):
    path = directory / "hunt-ai-assessment-plan-v11.json"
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
    if (not isinstance(data, dict) or data.get("schema_version") != 11
            or data.get("target") != hostname or data.get("workspace") != label):
        return None, "binding_or_schema_mismatch"
    if (data.get("analysis_mode") != "read_only_advisory_assessment_planning"
            or data.get("authorization_status") != "not_assessed"
            or data.get("active_testing_permitted") is not False
            or data.get("plan_is_executable") is not False
            or data.get("target_requests") is not False
            or data.get("scanner_execution") is not False
            or data.get("model_invoked") is not False
            or data.get("workflow_state") not in {
                "planning_blocked", "prerequisites_required",
                "analyst_plan_ready", "no_work_items"
            }
            or not isinstance(data.get("tasks"), list)
            or not isinstance(data.get("summary"), dict)):
        return None, "invalid_nested_structure"
    for task in data["tasks"]:
        if (not isinstance(task, dict)
                or task.get("execution_mode") != "manual_analyst"
                or task.get("completion_requires_analyst") is not True
                or not isinstance(task.get("task_id"), str)
                or not isinstance(task.get("title"), str)):
            return None, "invalid_nested_structure"
    return data, "available"


def build_report_v12(root, label, hostname, scope_checked, stop_active, available_actions):
    """Build a local preflight packet; never approve or execute an action."""
    root = Path(root).resolve()
    directory = _report_directory(root, label)
    source, source_status = _load_v11(directory, label, hostname)
    blockers = []
    if source_status != "available":
        blockers.append("v11_" + source_status)
    if scope_checked is not True:
        blockers.append("scope_not_revalidated")
    if stop_active is not False:
        blockers.append("stop_active_or_unverified")

    actions = []
    if not isinstance(available_actions, list):
        blockers.append("action_inventory_invalid")
    else:
        for item in available_actions:
            if (not isinstance(item, dict)
                    or item.get("module") not in ALLOWED_MODULES
                    or not isinstance(item.get("auth"), bool)):
                blockers.append("action_inventory_invalid")
                actions = []
                break
            pair = {"module": item["module"], "auth": item["auth"]}
            if pair not in actions:
                actions.append(pair)

    if source is not None:
        if source.get("workflow_state") == "planning_blocked":
            blockers.append("v11_assessment_plan_blocked")
        elif source.get("workflow_state") != "analyst_plan_ready":
            blockers.append("v11_prerequisites_not_complete")
    if blockers:
        state = "preflight_blocked"
    elif not actions:
        state = "no_eligible_actions"
    else:
        state = "operator_review_required"

    return {
        "schema_version": 12,
        "engine": "HUNT AI Intelligence Engine V12",
        "target": hostname,
        "workspace": label,
        "analysis_mode": "local_non_executable_execution_preflight",
        "preflight_state": state,
        "source_v11_status": source_status,
        "source_v11_workflow_state": source.get("workflow_state") if source else None,
        "gates": {
            "v11_source_valid": source_status == "available",
            "scope_revalidated": scope_checked is True,
            "stop_clear": stop_active is False,
            "eligible_action_inventory_present": bool(actions),
            "written_authorization": "operator_must_verify_outside_hunt",
            "explicit_action_approval": "not_requested",
        },
        "eligible_action_pairs": actions,
        "blockers": sorted(set(blockers)),
        "authorization_status": "not_assessed",
        "active_testing_permitted": False,
        "approval_granted": False,
        "execution_started": False,
        "target_requests": False,
        "scanner_execution": False,
        "model_invoked": False,
        "next_step": (
            "An operator must independently verify written authorization and program rules, "
            "then create and review a fresh HUNT AI plan. This packet is not approval."
            if state == "operator_review_required" else
            "Resolve every blocker and regenerate the V11/V12 local records before considering a new plan."
            if state == "preflight_blocked" else
            "No currently eligible allowlisted action was found. Review local evidence and tool readiness."
        ),
        "limitations": [
            "V12 is a preflight and review packet only; it does not create, approve, or execute a plan.",
            "A local scope allowlist is not proof of written authorization.",
            "The operator must independently verify written authorization, permitted techniques, and program rules.",
            "Only the existing deterministic plan and explicit APPROVE execution path can request an allowlisted action.",
            "The AI cannot approve its own proposal; each fresh plan must be reviewed by the operator.",
            "Scope, STOP, session, exact-host URL, module, and execution checks are revalidated by the existing controller and modules.",
            "Eligible action pairs indicate local tool/evidence availability, not that testing is authorized or appropriate.",
        ],
    }


def render_markdown_v12(report):
    lines = [
        "# HUNT AI V12 — Execution Preflight and Approval Packet", "",
        f"- Target: `{report['target']}`",
        f"- Workspace: `{report['workspace']}`",
        f"- Preflight state: **{report['preflight_state']}**",
        f"- V11 source: **{report['source_v11_status']}**",
        f"- Authorization: **{report['authorization_status']}**",
        f"- Approval granted: **No**",
        f"- Execution started: **No**",
        "", "## Deterministic gates", "",
    ]
    for key, value in report["gates"].items():
        lines.append(f"- {key}: **{value}**")
    lines.extend(["", "## Locally eligible action pairs", ""])
    if report["eligible_action_pairs"]:
        lines.extend(
            f"- {item['module']} (authenticated={str(item['auth']).lower()})"
            for item in report["eligible_action_pairs"]
        )
    else:
        lines.append("- None")
    lines.extend(["", "## Blockers", ""])
    lines.extend(f"- {item}" for item in report["blockers"])
    if not report["blockers"]:
        lines.append("- None detected by this local preflight.")
    lines.extend(["", "## Required next step", "", report["next_step"],
                  "", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def save_report_v12(root, label, report):
    directory = _report_directory(Path(root).resolve(), label)
    payloads = {
        "hunt-ai-execution-preflight-v12.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
        "hunt-ai-execution-preflight-v12.md": render_markdown_v12(report),
    }
    written = []
    for name, content in payloads.items():
        destination = directory / name
        if destination.is_symlink():
            raise ValueError("Refusing to replace a symlinked V12 report.")
        fd, temporary = tempfile.mkstemp(prefix=".hunt-ai-v12-", dir=str(directory))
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
