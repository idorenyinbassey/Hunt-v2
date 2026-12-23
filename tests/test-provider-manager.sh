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

root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "ai"))
spec = importlib.util.spec_from_file_location("provider_manager_test", root / "ai" / "provider_manager.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

with tempfile.TemporaryDirectory() as temp:
    base = pathlib.Path(temp)
    config_path = base / "private" / "ai" / "provider.json"
    config_path.parent.mkdir(parents=True)
    config_path.parent.chmod(0o700)
    missing = module.build_provider_inventory(config_path)
    assert missing["configuration"]["status"] == "not_configured"
    assert missing["network_checks_performed"] is False
    assert {x["id"] for x in missing["catalog"]} >= {
        "local_openai_compatible", "gemini", "groq", "openrouter", "cloudflare_workers_ai", "cerebras"
    }
    assert {x["id"] for x in missing["catalog"] if x["status"] == "profile_setup_supported"} == {"groq", "openrouter"}
    assert all(x["status"] == "catalog_only" for x in missing["catalog"] if x["mode"] == "cloud" and x["id"] not in {"groq", "openrouter"})

    config = {
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5:1.5b",
        "api_key": "DO_NOT_DISPLAY_THIS_SECRET",
    }
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    inventory = module.build_provider_inventory(config_path)
    active = inventory["configuration"]
    assert active["status"] == "configured"
    assert active["provider_id"] == "local_openai_compatible"
    assert active["mode"] == "local"
    assert active["model"] == "qwen2.5:1.5b"
    assert active["api_key_configured"] is True
    rendered = module.render_provider_inventory(inventory)
    assert "DO_NOT_DISPLAY_THIS_SECRET" not in rendered
    secret_path = base / "private" / "ai" / "provider.secret"
    from provider_secrets import write_provider_secret
    write_provider_secret(secret_path, "SEPARATE_SECRET_NEVER_RENDER")
    config.pop("api_key")
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    separate_inventory = module.build_provider_inventory(config_path, secret_path)
    assert separate_inventory["configuration"]["api_key_configured"] is True
    assert "SEPARATE_SECRET_NEVER_RENDER" not in module.render_provider_inventory(separate_inventory)
    secret_path.unlink()
    vault_path = base / "private" / "ai" / "provider-vault.age"
    vault_path.write_bytes(b"age-encryption.org/v1\\nTEST-CIPHERTEXT")
    vault_path.chmod(0o600)
    vault_inventory = module.build_provider_inventory(config_path, secret_path, vault_path)
    assert vault_inventory["configuration"]["status"] == "configured"
    assert vault_inventory["configuration"]["api_key_configured"] is True
    assert vault_inventory["configuration"]["credential_storage"] == "age_encrypted_vault"
    assert vault_inventory["configuration"]["vault_locked"] is True
    assert "TEST-CIPHERTEXT" not in module.render_provider_inventory(vault_inventory)
    write_provider_secret(secret_path, "SEPARATE_SECRET_NEVER_RENDER")
    config["api_key"] = "inline-secret"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    assert module.build_provider_inventory(config_path, secret_path)["configuration"]["status"] == "blocked"
    secret_path.unlink()
    config.pop("api_key")
    assert "Credentials displayed: **No**" in rendered
    assert "Network checks: **No**" in rendered

    config["mode"] = []
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    assert module.build_provider_inventory(config_path)["configuration"]["status"] == "blocked"

    config["mode"] = "local"
    config["api_key"] = []
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    assert module.build_provider_inventory(config_path)["configuration"]["status"] == "blocked"
    config["api_key"] = "DO_NOT_DISPLAY_THIS_SECRET"

    config["mode"] = "local"
    config["base_url"] = "https://remote.example/v1"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    assert module.build_provider_inventory(config_path)["configuration"]["status"] == "blocked"

    config.pop("api_key", None)
    config["mode"] = "cloud"
    config["base_url"] = "https://remote.example/v1"
    config["cloud_opt_in"] = False
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    assert module.build_provider_inventory(config_path, None, vault_path)["configuration"]["status"] == "blocked"
    cloud = module.build_provider_inventory(config_path)["configuration"]
    assert cloud["status"] == "configured"
    assert cloud["mode"] == "cloud"
    assert cloud["cloud_opt_in"] is False

    config_path.chmod(0o644)
    assert module.build_provider_inventory(config_path)["configuration"]["status"] == "blocked"
    config_path.chmod(0o600)
    config_path.unlink()
    config_path.symlink_to(base / "outside.json")
    assert module.build_provider_inventory(config_path)["configuration"]["status"] == "blocked"

    # Exercise the actual CLI route against an isolated HUNT_ROOT.
    import subprocess
    env = dict(os.environ)
    env["HUNT_ROOT"] = str(base)
    command = subprocess.run(
        [sys.executable, str(root / "ai" / "hunt-ai.py"), "provider-manager-v1"],
        cwd=str(root), env=env, text=True, capture_output=True, timeout=15,
    )
    assert command.returncode == 0, command.stderr
    assert "HUNT AI Provider Manager V1" in command.stdout
    assert "Network checks: **No**" in command.stdout

print("HUNT AI Provider Manager V1 tests passed")
PY
