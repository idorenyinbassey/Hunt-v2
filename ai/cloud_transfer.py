"""Minimized, previewed evidence transfer for explicitly opted-in cloud inference."""
import hashlib
import json
import re

from provider_policy import (
    ProviderPolicyError,
    require_cloud_opt_in,
    sanitize_cloud_evidence,
)


def _safe_int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def build_cloud_evidence(config, context):
    """Build a narrow allowlisted payload; never serialize the controller context."""
    require_cloud_opt_in(config)
    if not isinstance(context, dict):
        raise ProviderPolicyError("provider context is invalid")

    counts = context.get("recon_file_line_counts")
    counts = counts if isinstance(counts, dict) else {}
    workspace = context.get("workspace_context")
    workspace = workspace if isinstance(workspace, dict) else {}
    summaries = workspace.get("recon_file_summaries")
    summaries = summaries if isinstance(summaries, dict) else {}

    safe_summaries = {}
    for filename in ("urls.txt", "gf_xss.txt", "gf_sqli.txt", "gf_idor.txt",
                     "gf_lfi.txt", "gf_rce.txt"):
        item = summaries.get(filename)
        if not isinstance(item, dict):
            safe_summaries[filename] = {"status": "not_available"}
            continue
        status = item.get("status")
        allowed_statuses = {"available", "empty", "unparseable", "not_available", "unsafe"}
        safe_summaries[filename] = {
            "status": status if isinstance(status, str) and status in allowed_statuses else "unknown",
            "line_count": _safe_int(item.get("line_count")),
            "exact_host_url_count": _safe_int(item.get("exact_host_url_count")),
            "exact_host_query_url_count": _safe_int(item.get("exact_host_query_url_count")),
            "file_age_days": _safe_int(item.get("file_age_days")),
        }

    action_list = context.get("available_actions")
    safe_actions = []
    if isinstance(action_list, list):
        for action in action_list[:6]:
            if (isinstance(action, dict)
                    and isinstance(action.get("module"), str)
                    and action.get("module") in {"xsstrike", "dalfox", "sstimap"}
                    and isinstance(action.get("auth"), bool)):
                safe_actions.append({
                    "module": action["module"],
                    "auth": action["auth"],
                })

    target = context.get("target_hostname")
    if not isinstance(target, str):
        raise ProviderPolicyError("selected target hostname is invalid")
    labels = target.lower().split(".")
    if (len(target) > 253 or not labels
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                   for part in labels)):
        raise ProviderPolicyError("selected target hostname is invalid")

    evidence = {
        "target_hostname": target.lower(),
        "analysis_only": context.get("analysis_only") is True,
        "recon_file_line_counts": {
            "urls.txt": _safe_int(counts.get("urls.txt")),
            "gf_xss.txt": _safe_int(counts.get("gf_xss.txt")),
        },
        "workspace_context": {
            "workspace_directory_present": workspace.get("workspace_directory_present") is True,
            "recon_directory_present": workspace.get("recon_directory_present") is True,
            "recon_file_summaries": safe_summaries,
        },
        "sstimap_candidate_counts": {
            "unauthenticated": _safe_int(
                (context.get("sstimap_candidate_counts") or {}).get("unauthenticated")
                if isinstance(context.get("sstimap_candidate_counts"), dict) else 0
            ),
            "authenticated": _safe_int(
                (context.get("sstimap_candidate_counts") or {}).get("authenticated")
                if isinstance(context.get("sstimap_candidate_counts"), dict) else 0
            ),
        },
        "available_actions": safe_actions,
    }
    sanitized = sanitize_cloud_evidence(evidence)
    # The generic sanitizer intentionally strips every auth-named key. Re-add
    # only this controller-generated boolean from the strict module allowlist;
    # it is an action attribute, not an authentication secret or credential.
    sanitized["available_actions"] = safe_actions
    return sanitized


def confirm_cloud_transfer(config, evidence, input_fn=None, output_fn=None):
    """Show the exact sanitized payload and require a per-request SEND confirmation."""
    require_cloud_opt_in(config)
    input_fn = input if input_fn is None else input_fn
    output_fn = print if output_fn is None else output_fn
    provider = re.sub(r"[^A-Za-z0-9_.-]", "_", config["provider"])[:80]
    model = re.sub(r"[^A-Za-z0-9_./:-]", "_", config["model"])[:120]
    output_fn("CLOUD DATA TRANSFER PREVIEW")
    output_fn("Provider: " + provider)
    output_fn("Model: " + model)
    budget_disclosure = config.get("budget_disclosure")
    if isinstance(budget_disclosure, str) and len(budget_disclosure) <= 1000:
        output_fn("Request budget: " + re.sub(r"[\\x00-\\x1f\\x7f-\\x9f]", " ", budget_disclosure))
    output_fn("The following minimized evidence will leave this device:")
    try:
        canonical = json.dumps(evidence, ensure_ascii=True, separators=(",", ":"),
                               sort_keys=True, allow_nan=False)
        pretty = json.dumps(json.loads(canonical), ensure_ascii=True, indent=2,
                            sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ProviderPolicyError("cloud evidence cannot be safely serialized") from exc
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    output_fn(pretty)
    output_fn("Exact evidence payload SHA-256: " + digest)
    output_fn("No target API keys, cookies, tokens, passwords, session labels, or encrypted session contents are included in the evidence.")
    adapter = config.get("adapter", "openai_compatible")
    auth_location = ("x-goog-api-key header" if adapter == "google_gemini"
                     else "Authorization header")
    output_fn("The configured provider API key, if any, is sent only in the HTTPS " + auth_location + " for provider authentication; it is not in the evidence body.")
    output_fn("No raw URL, URL path, query value, local filesystem path, or scope file is included.")
    output_fn("Cloud provider retention and training policies are controlled by that provider.")
    if input_fn("Type SEND to transmit this exact preview, or anything else to cancel: ") != "SEND":
        raise SystemExit("Cloud transfer cancelled; no provider request was sent.")
    # Return the canonical serialized evidence. The caller must use this exact
    # string as the user message, not re-serialize a mutable evidence object.
    return canonical
