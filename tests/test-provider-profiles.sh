#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
from unittest import mock

root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("provider_profiles_test", root / "ai" / "provider_profiles.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

with tempfile.TemporaryDirectory() as temp:
    base = pathlib.Path(temp)
    path = base / "private" / "ai" / "provider-profiles.json"
    assert module.list_cloud_profiles(path) == []
    groq = module.save_cloud_profile(path, "groq", "openai/gpt-oss-20b")
    openrouter = module.save_cloud_profile(path, "openrouter", "meta-llama/llama-3.3-70b-instruct:free")
    gemini = module.save_cloud_profile(path, "gemini", "gemini-2.5-flash")
    assert module.get_cloud_profile(path, "gemini")["base_url"] == "https://generativelanguage.googleapis.com/v1beta"
    assert module.get_cloud_profile(path, "gemini")["adapter"] == "google_gemini"
    assert module.get_cloud_profile(path, "groq")["base_url"] == "https://api.groq.com/openai/v1"
    assert module.get_cloud_profile(path, "openrouter")["base_url"] == "https://openrouter.ai/api/v1"
    assert module._validate_model("vendor_model_v1") == "vendor_model_v1"
    profiles = module.list_cloud_profiles(path)
    assert [item["provider_id"] for item in profiles] == ["gemini", "groq", "openrouter"]
    assert all(item["mode"] == "cloud" for item in profiles)
    assert all(item["credential_storage"].startswith("age_encrypted_vault") for item in profiles)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    print("PASS: fixed Gemini, Groq and OpenRouter profiles save with private permissions")

    for provider_id, model in (
        ("unknown", "model-x"),
        ("groq", ""),
        ("groq", "model name with spaces"),
        ("groq", "../escape"),
        ("groq", "model\nheader"),
    ):
        try:
            module.save_cloud_profile(path, provider_id, model)
        except module.ProviderProfileError:
            pass
        else:
            raise AssertionError(f"unsafe profile accepted: {provider_id!r}, {model!r}")
    print("PASS: unknown providers and malformed model identifiers are rejected")

    original = path.read_bytes()
    replace = module.os.replace
    with mock.patch.object(module.os, "replace", side_effect=OSError("simulated rename failure")):
        try:
            module.save_cloud_profile(path, "groq", "new-model")
        except module.ProviderProfileError:
            pass
        else:
            raise AssertionError("failed atomic replacement was accepted")
    assert path.read_bytes() == original
    assert not list(path.parent.glob("profiles.*.tmp"))
    print("PASS: failed atomic replacement preserves existing profiles and cleans temporary files")

    tampered = json.loads(path.read_text())
    tampered["profiles"]["groq"]["base_url"] = "https://attacker.example/v1"
    path.write_text(json.dumps(tampered))
    path.chmod(0o600)
    try:
        module.list_cloud_profiles(path)
    except module.ProviderProfileError:
        pass
    else:
        raise AssertionError("tampered provider endpoint was accepted")
    path.write_bytes(original)
    path.chmod(0o600)
    print("PASS: modified provider endpoints are rejected")

    path.chmod(0o644)
    try:
        module.list_cloud_profiles(path)
    except module.ProviderProfileError:
        pass
    else:
        raise AssertionError("permissive profile file accepted")
    path.chmod(0o600)
    print("PASS: permissive profile files are rejected")

    path.write_bytes(b'{"version":1,"version":1,"profiles":{}}')
    path.chmod(0o600)
    try:
        module.list_cloud_profiles(path)
    except module.ProviderProfileError:
        pass
    else:
        raise AssertionError("duplicate JSON fields accepted")
    path.write_bytes(original)
    path.chmod(0o600)
    print("PASS: duplicate JSON fields are rejected")

    outside = base / "outside"
    outside.mkdir()
    link = base / "linked"
    link.symlink_to(outside, target_is_directory=True)
    try:
        module.list_cloud_profiles(link / "provider-profiles.json")
    except module.ProviderProfileError:
        pass
    else:
        raise AssertionError("symlinked profile parent accepted")
    print("PASS: symlinked profile parent directories are rejected")

    path.parent.chmod(0o755)
    try:
        module.list_cloud_profiles(path)
    except module.ProviderProfileError:
        pass
    else:
        raise AssertionError("permissive profile directory accepted")
    path.parent.chmod(0o700)
    print("PASS: permissive profile directories are rejected")


# Exercise controller command wiring without touching real credentials or
# making provider network requests.
import contextlib
import io
os.environ["HUNT_ROOT"] = temp
controller_spec = importlib.util.spec_from_file_location("hunt_ai_profiles_controller", root / "ai" / "hunt-ai.py")
controller = importlib.util.module_from_spec(controller_spec)
controller_spec.loader.exec_module(controller)
with mock.patch("builtins.input", side_effect=["gemini-2.5-flash", "CONFIGURE"]):
    controller.provider_cloud_profile_set("gemini")
assert controller.PROFILE_FILE.is_file()
assert module.get_cloud_profile(controller.PROFILE_FILE, "gemini")["adapter"] == "google_gemini"
# The following controller credential-management checks intentionally use Groq.
module.save_cloud_profile(controller.PROFILE_FILE, "groq", "openai/gpt-oss-20b")
assert controller.VAULT_FILE != controller.CLOUD_VAULT_FILE
with contextlib.redirect_stdout(io.StringIO()) as rendered:
    controller.provider_cloud_profile_list()
assert "Google Gemini" in rendered.getvalue()
assert "Cloud consent: **disabled**" in rendered.getvalue()
assert "Credentials displayed or decrypted: **No**" in rendered.getvalue()

controller._require_controlling_tty = lambda: None
stored = {}
controller.set_provider_credential = lambda path, provider_id, secret: stored.update(
    path=path, provider_id=provider_id, secret=secret
)
with mock.patch("getpass.getpass", return_value="test-cloud-key"):
    controller.provider_cloud_key_set("groq")
assert stored["path"] == controller.CLOUD_VAULT_FILE
assert stored["path"] != controller.VAULT_FILE
assert stored["provider_id"] == "groq"
assert stored["secret"] == "test-cloud-key"

cleared = {}
controller.remove_provider_credential = lambda path, provider_id: cleared.update(
    path=path, provider_id=provider_id
)
with mock.patch("builtins.input", return_value="CLEAR"):
    controller.provider_cloud_key_clear("groq")
assert cleared == {"path": controller.CLOUD_VAULT_FILE, "provider_id": "groq"}

# A vault containing another provider's key must not enable consent for Groq.
controller._write_private_cloud_state(controller.CLOUD_SELECTION_FILE, {
    "provider_id": "groq", "model": "openai/gpt-oss-20b",
})
credential_lookups = []
def missing_selected_key(path, provider_id):
    credential_lookups.append((path, provider_id))
    raise controller.ProviderVaultError("no credential is stored for the selected provider")
controller.get_provider_credential = missing_selected_key
controller._read_controlling_tty = lambda prompt: (_ for _ in ()).throw(
    AssertionError("consent prompt shown without selected provider credential")
)
try:
    controller.provider_cloud_consent("enable")
except SystemExit as exc:
    assert "selected provider API key" in str(exc)
else:
    raise AssertionError("consent enabled without the selected provider's credential")
assert credential_lookups == [(controller.CLOUD_VAULT_FILE, "groq")]

# A matching selected-provider credential reaches the explicit consent prompt.
credential_lookups.clear()
controller.get_provider_credential = lambda path, provider_id: (
    credential_lookups.append((path, provider_id)) or "temporary-test-key"
)
controller._read_controlling_tty = lambda prompt: "CANCEL"
controller._write_controlling_tty = lambda message: None
controller.provider_cloud_consent("enable")
assert credential_lookups == [(controller.CLOUD_VAULT_FILE, "groq")]
print("PASS: cloud consent verifies the selected provider credential, not global vault presence")

status_paths = []
controller.vault_status = lambda path: status_paths.append(path) or {"configured": True, "locked": True}
with contextlib.redirect_stdout(io.StringIO()) as vault_output:
    controller.provider_cloud_vault_status()
assert status_paths == [controller.CLOUD_VAULT_FILE]
assert "Separate from local Ollama vault: **Yes**" in vault_output.getvalue()
assert "Cloud consent: **disabled**" in vault_output.getvalue()
print("PASS: controller keeps cloud credentials in a separate encrypted vault")
print("HUNT AI cloud provider profile tests passed")
PY
