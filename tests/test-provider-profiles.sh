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
    assert module.get_cloud_profile(path, "groq")["base_url"] == "https://api.groq.com/openai/v1"
    assert module.get_cloud_profile(path, "openrouter")["base_url"] == "https://openrouter.ai/api/v1"
    profiles = module.list_cloud_profiles(path)
    assert [item["provider_id"] for item in profiles] == ["groq", "openrouter"]
    assert all(item["mode"] == "cloud" for item in profiles)
    assert all(item["credential_storage"].startswith("age_encrypted_vault") for item in profiles)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    print("PASS: fixed Groq and OpenRouter profiles save with private permissions")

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

print("HUNT AI cloud provider profile tests passed")
PY
