"""Read-only provider catalog and local configuration inventory for HUNT AI.

This inventory performs no network checks and never reveals provider
credentials. Groq and OpenRouter profile setup is handled by a separate module;
cloud inference remains disabled.
"""
import json
import stat
from pathlib import Path
import re
from urllib.parse import urlparse
from provider_secrets import ProviderSecretError, provider_secret_configured


CATALOG = (
    {
        "id": "local_openai_compatible",
        "name": "Local OpenAI-compatible endpoint",
        "mode": "local",
        "status": "supported_existing",
        "adapter": "openai_compatible",
        "endpoint_policy": "loopback_only",
        "notes": "Existing local /v1 path; Ollama is the documented example.",
    },
    {
        "id": "gemini",
        "name": "Google Gemini API",
        "mode": "cloud",
        "status": "catalog_only",
        "adapter": "provider_specific_pending",
        "endpoint_policy": "https_only",
        "notes": "Cloud setup and provider-specific integration are not enabled.",
    },
    {
        "id": "groq",
        "name": "GroqCloud",
        "mode": "cloud",
        "status": "profile_setup_supported",
        "adapter": "openai_compatible",
        "endpoint_policy": "fixed_https_only",
        "notes": "Fixed-endpoint profile and encrypted key storage are supported; cloud inference remains disabled.",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter",
        "mode": "cloud",
        "status": "profile_setup_supported",
        "adapter": "openai_compatible",
        "endpoint_policy": "fixed_https_only",
        "notes": "Fixed-endpoint profile and encrypted key storage are supported; cloud inference remains disabled.",
    },
    {
        "id": "cloudflare_workers_ai",
        "name": "Cloudflare Workers AI",
        "mode": "cloud",
        "status": "catalog_only",
        "adapter": "provider_specific_pending",
        "endpoint_policy": "https_only",
        "notes": "Cloud setup, key storage, quota handling and integration are pending.",
    },
    {
        "id": "cerebras",
        "name": "Cerebras Inference",
        "mode": "cloud",
        "status": "catalog_only",
        "adapter": "openai_compatible_planned",
        "endpoint_policy": "https_only",
        "notes": "Trial/paid service; cloud setup and integration are pending.",
    },
)


class ProviderManagerError(ValueError):
    """Raised when provider inventory cannot be read safely."""


def _terminal_safe(value, limit=253):
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value))[:limit]


def _classify_config(config):
    if not isinstance(config, dict):
        raise ProviderManagerError("provider configuration must be an object")
    base_url = config.get("base_url")
    model = config.get("model")
    if not isinstance(base_url, str) or not base_url:
        raise ProviderManagerError("provider base URL is missing")
    if not isinstance(model, str) or not model.strip():
        raise ProviderManagerError("provider model is missing")
    parsed = urlparse(base_url.rstrip("/"))
    try:
        parsed.port
    except ValueError as exc:
        raise ProviderManagerError("provider endpoint has an invalid port") from exc
    host = parsed.hostname
    local = host in {"127.0.0.1", "localhost", "::1"}
    if (not host or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.scheme != "https" and not (parsed.scheme == "http" and local)):
        raise ProviderManagerError("provider endpoint must use HTTPS or loopback HTTP")
    mode = config.get("mode")
    if mode is None:
        mode = "local" if local else "cloud"
    if not isinstance(mode, str):
        raise ProviderManagerError("provider mode is invalid")
    if mode == "local" and not local:
        raise ProviderManagerError("local mode requires a loopback endpoint")
    if mode == "cloud" and (local or parsed.scheme != "https"):
        raise ProviderManagerError("cloud mode requires a remote HTTPS endpoint")
    if mode not in {"local", "cloud"}:
        raise ProviderManagerError("unsupported provider mode")
    adapter = config.get("adapter", "openai_compatible")
    if not isinstance(adapter, str) or adapter != "openai_compatible":
        raise ProviderManagerError("configured provider adapter is not supported")
    if "api_key" in config and not isinstance(config["api_key"], str):
        raise ProviderManagerError("provider API key field has an invalid type")
    provider_id = config.get("provider")
    if not isinstance(provider_id, str) or not provider_id.strip():
        provider_id = "local_openai_compatible" if local else "custom_cloud"
    # Deliberately return only non-secret metadata. Never return api_key.
    return {
        "provider_id": _terminal_safe(provider_id, 80),
        "mode": mode,
        "model": _terminal_safe(model, 160),
        "adapter": adapter,
        "endpoint_host": _terminal_safe(host, 253),
        "endpoint_path": _terminal_safe(parsed.path, 160),
        "api_key_configured": bool(config.get("api_key")),
        "cloud_opt_in": config.get("cloud_opt_in") is True,
        "consent_version_current": config.get("consent_version") == "1",
    }


def build_provider_inventory(config_path, secret_path=None, vault_path=None):
    """Return a safe provider catalog and configuration summary; no network I/O."""
    path = Path(config_path)
    parent = path.parent
    result = {
        "schema_version": 1,
        "network_checks_performed": False,
        "catalog": [dict(item) for item in CATALOG],
        "configuration": {"status": "not_configured"},
    }
    if parent.is_symlink() or path.is_symlink():
        result["configuration"] = {
            "status": "blocked",
            "reason": "provider configuration path must not contain symlinks",
        }
        return result
    if not path.exists():
        return result
    try:
        if not path.is_file():
            raise ProviderManagerError("provider configuration is not a regular file")
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ProviderManagerError("provider configuration permissions are too open")
        if path.stat().st_size > 64 * 1024:
            raise ProviderManagerError("provider configuration exceeds the size limit")
        config = json.loads(path.read_text(encoding="utf-8"))
        summary = _classify_config(config)
        secret_configured = provider_secret_configured(secret_path) if secret_path is not None else False
        vault_configured = False
        if vault_path is not None:
            vault = Path(vault_path)
            if vault.is_symlink() or vault.parent.is_symlink():
                raise ProviderManagerError("encrypted provider vault path must not contain symlinks")
            if vault.exists():
                parent_info = vault.parent.stat()
                if not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700:
                    raise ProviderManagerError("encrypted provider vault directory permissions are unsafe")
                info = vault.lstat()
                if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size <= 0 or info.st_size > 64 * 1024:
                    raise ProviderManagerError("encrypted provider vault file type, permissions, or size are unsafe")
                vault_configured = True
        if vault_configured and summary["mode"] != "local":
            raise ProviderManagerError("encrypted provider vault is local-profile-only; cloud credentials remain disabled")
        if sum((bool(config.get("api_key")), secret_configured, vault_configured)) > 1:
            raise ProviderManagerError("multiple provider credential stores exist; resolve the conflict")
        summary["api_key_configured"] = bool(config.get("api_key")) or secret_configured or vault_configured
        summary["credential_storage"] = (
            "age_encrypted_vault" if vault_configured else
            "legacy_permission_restricted" if secret_configured else
            "inline_legacy" if config.get("api_key") else "none"
        )
        summary["vault_locked"] = True
        result["configuration"] = {
            "status": "configured",
            **summary,
        }
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result["configuration"] = {
            "status": "blocked",
            "reason": str(exc)[:240],
        }
    return result


def render_provider_inventory(inventory):
    """Render a terminal-safe, credential-free provider inventory."""
    lines = [
        "# HUNT AI Provider Manager V1",
        "",
        "- Mode: **read-only provider inventory**",
        "- Network checks: **No**",
        "- Configuration changes: **No**",
        "- Credentials displayed: **No**",
        "",
        "## Current configuration",
    ]
    config = inventory.get("configuration", {})
    status = config.get("status", "unknown")
    lines.append("- Status: **" + str(status) + "**")
    if status == "configured":
        for key, label in (
            ("provider_id", "Provider"),
            ("mode", "Mode"),
            ("model", "Model"),
            ("adapter", "Adapter"),
            ("endpoint_host", "Endpoint host"),
            ("endpoint_path", "Endpoint path"),
            ("api_key_configured", "API key configured"),
            ("credential_storage", "Credential storage"),
            ("vault_locked", "Vault locked"),
            ("cloud_opt_in", "Cloud opt-in recorded"),
            ("consent_version_current", "Cloud consent version current"),
        ):
            value = config.get(key)
            lines.append("- " + label + ": **" + str(value) + "**")
    elif config.get("reason"):
        lines.append("- Reason: " + str(config["reason"]).replace("\n", " ")[:240])
    lines.extend([
        "",
        "## Provider catalog",
        "",
        "| Provider | Mode | Status | Adapter |",
        "|---|---|---|---|",
    ])
    for item in inventory.get("catalog", []):
        lines.append(
            "| " + str(item["name"]) + " | " + str(item["mode"]) + " | "
            + str(item["status"]) + " | " + str(item["adapter"]) + " |"
        )
    lines.extend([
        "",
        "Catalog entries do not imply live availability, account eligibility, a free quota, or integration support.",
        "Groq and OpenRouter profile metadata and encrypted credentials can be configured; cloud inference remains disabled.",
        "",
    ])
    return "\n".join(lines)
