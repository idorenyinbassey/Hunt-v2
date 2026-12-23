#!/usr/bin/env bash
# Offline tests for deterministic Hybrid routing at the HUNT AI controller boundary.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

python3 - "$ROOT" <<'PY'
import importlib.util
import pathlib
import sys
from unittest import mock

root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("hunt_ai_hybrid_controller_test",
                                               root / "ai" / "hunt-ai.py")
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)

cloud = {
    "mode": "cloud", "cloud_opt_in": True, "consent_version": "1",
    "provider": "groq", "model": "test-model",
}

with mock.patch.object(controller, "local_provider_configured", return_value=True):
    # Ordinary recon summaries remain local even if Cloud is selected and consented.
    decision = controller.route_model_task("recon_summary", cloud)
    assert decision["route"] == "local", decision
    assert decision["automatic_fallback"] is False

    # Explicitly cloud-eligible classification can proceed only to the existing
    # preview/SEND gate; the routing layer itself never marks SEND as confirmed.
    decision = controller.route_model_task("model_assisted_classification", cloud)
    assert decision["route"] == "cloud_pending_send", decision
    assert decision["requires_existing_cloud_gates"] is True
    assert decision["provider_invoked"] is False
    assert decision["evidence_loaded"] is False
    assert decision["automatic_fallback"] is False

    # Without an enabled consent-bound cloud profile, Auto keeps local.
    decision = controller.route_model_task("model_assisted_classification", None)
    assert decision["route"] == "local", decision

    # Sensitive work remains local regardless of Cloud selection.
    for task in ("credential_analysis", "session_analysis", "raw_url_analysis",
                 "authenticated_evidence_review", "secret_exposure_review"):
        decision = controller.route_model_task(task, cloud)
        assert decision["route"] == "local", (task, decision)

with mock.patch.object(controller, "local_provider_configured", return_value=False):
    # No local provider means local-preferred work cannot silently use Cloud.
    decision = controller.route_model_task("recon_summary", cloud)
    assert decision["route"] == "blocked", decision

    # Unknown tasks fail closed even when Cloud consent exists.
    decision = controller.route_model_task("future_unclassified_task", cloud)
    assert decision["route"] == "blocked", decision

# The controller must require each call site to name its task class explicitly.
assert "def call_model(context, task):" in (root / "ai" / "hunt-ai.py").read_text()
source = (root / "ai" / "hunt-ai.py").read_text()
assert 'call_model(context, task="model_assisted_classification")' in source
assert 'call_model(provider_context, task="recon_summary")' in source

print("HUNT AI Hybrid controller integration tests passed")
PY
