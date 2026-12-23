#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import pathlib
import sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "ai"))
from hybrid_router import (
    CLOUD_ELIGIBLE_TASKS, LOCAL_ONLY_TASKS, decide_route, HybridRoutingError,
)

cloud = {
    "mode": "cloud", "cloud_opt_in": True, "consent_version": "1",
    "provider": "groq", "model": "test-model",
}

# Local is the default; no provider is ever invoked by a decision.
for task in LOCAL_ONLY_TASKS | CLOUD_ELIGIBLE_TASKS:
    result = decide_route(task, True)
    assert result["route"] == "local", (task, result)

# Unknown task classes must be blocked even when Local is available.
for preference in ("auto", "local", "cloud"):
    result = decide_route("future_unclassified_task", True, cloud_config=None,
                          preference=preference)
    assert result["route"] == "blocked", (preference, result)
    assert result["provider_invoked"] is False
    assert result["evidence_loaded"] is False
    assert result["automatic_fallback"] is False

# Sensitive classes can never be routed to cloud, even with consent and SEND.
for task in LOCAL_ONLY_TASKS:
    assert decide_route(task, False, cloud, "cloud", True)["route"] == "blocked"

# Cloud is strictly task-allowlisted and explicitly selected.
for task in CLOUD_ELIGIBLE_TASKS:
    assert decide_route(task, False, cloud, "cloud", False)["route"] == "cloud_pending_send"
    assert decide_route(task, False, cloud, "cloud", True)["route"] == "cloud"

for invalid in (
    None,
    {"mode": "cloud", "cloud_opt_in": False, "consent_version": "1",
     "provider": "groq", "model": "test-model"},
    {"mode": "cloud", "cloud_opt_in": True, "consent_version": "stale",
     "provider": "groq", "model": "test-model"},
):
    assert decide_route("large_corpus_synthesis", False, invalid, "cloud", True)["route"] == "blocked"

# No cloud routing by inference, and no implicit local/cloud fallback.
assert decide_route("large_corpus_synthesis", False, cloud, "auto", True)["route"] == "blocked"
assert decide_route("recon_summary", False, cloud, "cloud", True)["route"] == "blocked"
assert decide_route("recon_summary", True, cloud, "cloud", True)["route"] == "local"
assert decide_route("recon_summary", False, cloud, "local", True)["route"] == "blocked"
assert decide_route("unknown_future_task", False, cloud, "cloud", True)["route"] == "blocked"
assert decide_route("unknown_future_task", True, cloud, "cloud", True)["route"] == "blocked"

for args in (
    ("large_corpus_synthesis", "yes", cloud, "cloud", True),
    ("large_corpus_synthesis", False, cloud, "surprise", True),
    ("large_corpus_synthesis", False, cloud, "cloud", "SEND"),
):
    try:
        decide_route(*args)
    except HybridRoutingError:
        pass
    else:
        raise AssertionError("malformed routing input was accepted")

print("HUNT AI Hybrid Routing V1 tests passed")
PY
