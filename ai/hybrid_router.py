"""Deterministic, fail-closed task routing policy for HUNT AI Hybrid mode.

This module makes routing decisions only. It performs no provider calls, network
I/O, credential access, evidence loading, scanner execution, or fallback.
Cloud execution remains behind the existing consent, preview, exact SEND,
budget, STOP, and deterministic-controller gates.
"""
from provider_policy import ProviderPolicyError, require_cloud_opt_in


LOCAL_ONLY_TASKS = frozenset({
    "credential_analysis",
    "session_analysis",
    "raw_url_analysis",
    "authenticated_evidence_review",
    "secret_exposure_review",
})

LOCAL_PREFERRED_TASKS = frozenset({
    "recon_summary",
    "finding_triage",
    "report_drafting",
    "remediation_guidance",
})

CLOUD_ELIGIBLE_TASKS = frozenset({
    "large_corpus_synthesis",
    "model_assisted_classification",
    "long_form_report_drafting",
})

ALL_TASKS = LOCAL_ONLY_TASKS | LOCAL_PREFERRED_TASKS | CLOUD_ELIGIBLE_TASKS
PREFERENCES = frozenset({"auto", "local", "cloud"})


class HybridRoutingError(ValueError):
    """Raised when routing inputs are malformed or unsafe."""


def decide_route(task, local_available, cloud_config=None,
                 preference="auto", send_confirmed=False):
    """Return a metadata-only route decision; never invoke a provider.

    Unknown tasks fail closed to local. Local is the default when available.
    Cloud is considered only for explicitly cloud-eligible tasks when the
    operator selects cloud and current provider consent is valid. The caller
    must separately complete the evidence preview and exact SEND gate before
    any cloud request. No automatic fallback is ever proposed.
    """
    if not isinstance(task, str) or task not in ALL_TASKS:
        return _decision("blocked", "unknown", "task is not classified by the routing policy")
    if not isinstance(local_available, bool):
        raise HybridRoutingError("local availability must be an explicit boolean")
    if not isinstance(preference, str) or preference not in PREFERENCES:
        raise HybridRoutingError("routing preference is invalid")
    if not isinstance(send_confirmed, bool):
        raise HybridRoutingError("SEND state must be an explicit boolean")

    if task in LOCAL_ONLY_TASKS:
        if local_available:
            return _decision("local", task, "task is restricted to on-device processing")
        return _decision("blocked", task, "local-only task cannot run without a local provider")

    if preference == "local":
        if local_available:
            return _decision("local", task, "operator selected Local AI")
        return _decision("blocked", task, "operator selected Local AI but it is unavailable")

    if preference == "auto" and local_available:
        return _decision("local", task, "automatic mode prefers the available local provider")

    if task not in CLOUD_ELIGIBLE_TASKS:
        if local_available:
            return _decision("local", task, "task is not eligible for cloud processing")
        return _decision("blocked", task, "task is not eligible for cloud processing")

    if preference != "cloud":
        return _decision("blocked", task, "cloud routing requires an explicit operator selection")

    try:
        require_cloud_opt_in(cloud_config)
    except ProviderPolicyError:
        return _decision("blocked", task, "current provider-bound cloud consent is required")

    if send_confirmed is not True:
        return _decision("cloud_pending_send", task,
                         "cloud consent is valid; evidence preview and exact SEND are still required")

    return _decision("cloud", task,
                     "operator selected cloud for an eligible task and confirmed SEND")


def _decision(route, task, reason):
    return {
        "route": route,
        "task": task,
        "reason": reason,
        "provider_invoked": False,
        "evidence_loaded": False,
        "automatic_fallback": False,
        "requires_existing_cloud_gates": route in {"cloud", "cloud_pending_send"},
    }
