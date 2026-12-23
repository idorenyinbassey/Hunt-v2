#!/usr/bin/env bash
# Offline tests for deterministic Hybrid routing at the HUNT AI controller boundary.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

python3 - "$ROOT" <<'PY'
import importlib.util
import pathlib
import sys
import tempfile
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

with tempfile.TemporaryDirectory() as temp:
    controller.ROUTING_PREFERENCE_FILE = pathlib.Path(temp) / "routing-preference.json"
    controller.save_preference(controller.ROUTING_PREFERENCE_FILE, "cloud")
    with mock.patch.object(controller, "local_provider_configured", return_value=True):
        # Ordinary recon summaries remain local even when Cloud is preferred.
        decision = controller.route_model_task("recon_summary", cloud)
        assert decision["route"] == "local", decision
        assert decision["automatic_fallback"] is False

        # Cloud-eligible work reaches only the existing preview/SEND gate.
        decision = controller.route_model_task("model_assisted_classification", cloud)
        assert decision["route"] == "cloud_pending_send", decision
        assert decision["requires_existing_cloud_gates"] is True
        assert decision["provider_invoked"] is False
        assert decision["evidence_loaded"] is False
        assert decision["automatic_fallback"] is False

        # A Cloud preference without current consent is blocked, not bypassed.
        decision = controller.route_model_task("model_assisted_classification", None)
        assert decision["route"] == "blocked", decision

        # Local-only work remains local regardless of Cloud preference.
        for task in ("credential_analysis", "session_analysis", "raw_url_analysis",
                     "authenticated_evidence_review", "secret_exposure_review"):
            decision = controller.route_model_task(task, cloud)
            assert decision["route"] == "local", (task, decision)

    controller.save_preference(controller.ROUTING_PREFERENCE_FILE, "auto")
    with mock.patch.object(controller, "local_provider_configured", return_value=True):
        decision = controller.route_model_task("model_assisted_classification", None)
        assert decision["route"] == "local", decision

    with mock.patch.object(controller, "local_provider_configured", return_value=False):
        controller.save_preference(controller.ROUTING_PREFERENCE_FILE, "auto")
        decision = controller.route_model_task("recon_summary", cloud)
        assert decision["route"] == "blocked", decision
        decision = controller.route_model_task("future_unclassified_task", cloud)
        assert decision["route"] == "blocked", decision

# The controller must require each call site to name its task class explicitly.
source = (root / "ai" / "hunt-ai.py").read_text()
assert "def call_model(context, task):" in source
assert 'call_model(context, task="model_assisted_classification")' in source
assert 'call_model(provider_context, task="recon_summary")' in source
assert 'load_preference(ROUTING_PREFERENCE_FILE)' in source

print("HUNT AI Hybrid controller integration tests passed")
PY
