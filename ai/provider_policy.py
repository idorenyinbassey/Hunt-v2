"""Fail-closed cloud-transfer policy primitives for HUNT AI.

This module does not perform network I/O or grant assessment authorization.
The controller must call require_cloud_opt_in before any remote request and
must pass only the sanitized, size-bounded evidence returned here.
"""
import json
import re


CONSENT_VERSION = "1"
MAX_EVIDENCE_BYTES = 64 * 1024
MAX_DEPTH = 8

_SENSITIVE_KEY = re.compile(
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth(?:orization)?|cookie|session|credential|private[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
_PATTERNS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(Basic)\s+[A-Za-z0-9+/=]+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret)\b\s*[:=]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:set-cookie|cookie)\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
)


class ProviderPolicyError(ValueError):
    """Raised when cloud transfer policy or evidence validation fails."""


def require_cloud_opt_in(config):
    """Require explicit, versioned cloud consent; legacy configs fail closed."""
    if not isinstance(config, dict):
        raise ProviderPolicyError("provider configuration is invalid")
    if config.get("mode") != "cloud":
        raise ProviderPolicyError("cloud inference is not enabled")
    if config.get("cloud_opt_in") is not True:
        raise ProviderPolicyError("explicit cloud opt-in is required")
    if config.get("consent_version") != CONSENT_VERSION:
        raise ProviderPolicyError("cloud consent must be reviewed and renewed")
    provider = config.get("provider")
    if not isinstance(provider, str) or not provider.strip():
        raise ProviderPolicyError("cloud provider must be explicitly selected")
    model = config.get("model")
    if not isinstance(model, str) or not model.strip():
        raise ProviderPolicyError("cloud model must be explicitly selected")
    return True


def _sanitize(value, depth):
    if depth > MAX_DEPTH:
        raise ProviderPolicyError("evidence nesting exceeds the safety limit")
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProviderPolicyError("evidence object keys must be strings")
            if _SENSITIVE_KEY.search(key):
                continue
            clean[key] = _sanitize(item, depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, depth + 1) for item in value]
    if isinstance(value, str):
        result = value
        for pattern, replacement in _PATTERNS:
            result = pattern.sub(replacement, result)
        return result
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise ProviderPolicyError("evidence contains an unsupported data type")


def sanitize_cloud_evidence(evidence):
    """Return bounded JSON-safe evidence with secret-bearing fields removed."""
    if not isinstance(evidence, dict):
        raise ProviderPolicyError("cloud evidence must be a JSON object")
    sanitized = _sanitize(evidence, 0)
    try:
        encoded = json.dumps(sanitized, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ProviderPolicyError("cloud evidence is not JSON serializable") from exc
    if len(encoded.encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise ProviderPolicyError("sanitized cloud evidence exceeds the 64 KiB limit")
    return sanitized
