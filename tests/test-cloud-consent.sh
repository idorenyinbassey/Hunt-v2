#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
HUNT_ROOT="$TMP/hunt" python3 - "$ROOT/ai" <<'PY'
import importlib.util
import json
import os
import pathlib
import sys
from unittest import mock

sys.path.insert(0, sys.argv[1])
spec = importlib.util.spec_from_file_location("hunt_ai_cloud_consent_test",
                                               pathlib.Path(sys.argv[1]) / "hunt-ai.py")
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)

assert controller.load_cloud_request_config() is None
controller._require_controlling_tty = lambda: None
controller._read_controlling_tty = lambda _prompt: ""
controller._write_controlling_tty = lambda _message: None
controller.get_provider_credential = lambda _path, provider_id: "test-credential-for-" + provider_id

with mock.patch("builtins.input", side_effect=["llama-3.3-70b-versatile", "CONFIGURE"]):
    controller.provider_cloud_profile_set("groq")
selection = controller._read_private_cloud_state(controller.CLOUD_SELECTION_FILE)
consent = controller._read_private_cloud_state(controller.CLOUD_CONSENT_FILE)
assert selection == {"provider_id": "groq", "model": "llama-3.3-70b-versatile"}
assert consent == {"version": controller.CONSENT_VERSION, "enabled": False,
                   "provider_id": "groq", "model": "llama-3.3-70b-versatile"}
assert controller.load_cloud_request_config() is None

# Cancelling an update to an existing profile is a failed setup step.
with mock.patch("builtins.input", side_effect=["new-model-id", "CANCEL"]):
    assert controller.provider_cloud_profile_set("groq") is False
assert controller.get_cloud_profile(controller.PROFILE_FILE, "groq")["model"] == "llama-3.3-70b-versatile"
assert controller.load_cloud_request_config() is None

def unexpected_consent_prompt(_prompt):
    raise AssertionError("disabled cloud consent must not require a confirmation prompt")
controller._read_controlling_tty = unexpected_consent_prompt
assert controller.provider_cloud_consent("disable") is True

controller._read_controlling_tty = lambda _prompt: " ENABLE CLOUD"
assert controller.provider_cloud_consent("enable") is False
assert controller.load_cloud_request_config() is None

# No credential configured means consent cannot be enabled or prompted.
def missing_credential(_path, _provider_id):
    raise controller.ProviderVaultError("no credential is stored for the selected provider")
controller.get_provider_credential = missing_credential
prompt_calls = []
controller._read_controlling_tty = lambda prompt: prompt_calls.append(prompt) or "ENABLE CLOUD"
try:
    controller.provider_cloud_consent("enable")
except SystemExit as exc:
    assert "selected provider API key" in str(exc)
else:
    raise AssertionError("cloud consent enabled without an encrypted credential")
assert prompt_calls == []

controller.get_provider_credential = lambda _path, provider_id: "test-credential-for-" + provider_id
controller._read_controlling_tty = lambda _prompt: "ENABLE CLOUD"
controller.provider_cloud_consent("enable")
config = controller.load_cloud_request_config()
assert config["mode"] == "cloud" and config["cloud_opt_in"] is True
assert config["provider"] == "groq"
assert config["adapter"] == "openai_compatible"
assert config["base_url"] == "https://api.groq.com/openai/v1"

# A stale but disabled consent record is normalized without prompting so
# local inference can continue under the current schema.
controller._write_private_cloud_state(controller.CLOUD_CONSENT_FILE, {
    "version": "0", "enabled": False,
    "provider_id": "groq", "model": "old-model",
})
controller._read_controlling_tty = unexpected_consent_prompt
assert controller.provider_cloud_consent("disable") is True
normalized_disabled = controller._read_private_cloud_state(controller.CLOUD_CONSENT_FILE)
assert normalized_disabled == {"version": controller.CONSENT_VERSION, "enabled": False,
                               "provider_id": None, "model": None}
assert controller.load_cloud_request_config() is None

# Revocation remains available even when a readable consent record is stale.
controller._write_private_cloud_state(controller.CLOUD_CONSENT_FILE, {
    "version": "0", "enabled": True,
    "provider_id": "groq", "model": "llama-3.3-70b-versatile",
})
controller._read_controlling_tty = lambda _prompt: "DISABLE CLOUD"
assert controller.provider_cloud_consent("disable") is True
assert controller.load_cloud_request_config() is None
controller._read_controlling_tty = lambda _prompt: "ENABLE CLOUD"
assert controller.provider_cloud_consent("enable") is True

# A modified selection cannot reuse consent granted to a different provider/model.
controller.save_cloud_profile(controller.PROFILE_FILE, "gemini", "gemini-2.5-flash")
controller._write_private_cloud_state(controller.CLOUD_SELECTION_FILE, {
    "provider_id": "gemini", "model": "gemini-2.5-flash",
})
try:
    controller.load_cloud_request_config()
except SystemExit as exc:
    assert "not bound" in str(exc)
else:
    raise AssertionError("cloud consent was reused for a different provider")

with mock.patch("builtins.input", side_effect=["gemini-2.5-flash", "CONFIGURE"]):
    controller.provider_cloud_profile_set("gemini")
assert controller.load_cloud_request_config() is None
controller._read_controlling_tty = lambda _prompt: "ENABLE CLOUD"
controller.provider_cloud_consent("enable")
gemini = controller.load_cloud_request_config()
assert gemini["provider"] == "gemini" and gemini["adapter"] == "google_gemini"

controller._read_controlling_tty = lambda _prompt: "DISABLE CLOUD "
assert controller.provider_cloud_consent("disable") is False
assert controller.load_cloud_request_config() is not None
controller._read_controlling_tty = lambda _prompt: "DISABLE CLOUD"
assert controller.provider_cloud_consent("disable") is True
assert controller.load_cloud_request_config() is None

for path in (controller.CLOUD_SELECTION_FILE, controller.CLOUD_CONSENT_FILE):
    assert path.stat().st_mode & 0o777 == 0o600
    text = path.read_text(encoding="utf-8")
    assert "API_KEY" not in text and "cookie" not in text and "session" not in text

controller.CLOUD_CONSENT_FILE.write_text(
    '{"version":"1","version":"1","enabled":true,"provider_id":"gemini","model":"gemini-2.5-flash"}', encoding="utf-8"
)
controller.CLOUD_CONSENT_FILE.chmod(0o600)
try:
    controller.load_cloud_request_config()
except SystemExit:
    pass
else:
    raise AssertionError("duplicate cloud consent fields were accepted")

print("HUNT AI explicit cloud selection and consent tests passed")
PY
