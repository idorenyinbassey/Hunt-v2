"""Fixed-endpoint cloud provider profile storage (configuration only).

Profiles contain non-secret metadata. API credentials remain in the age vault,
keyed by provider ID. This module performs no network I/O and does not enable
cloud inference or grant cloud consent.
"""
import fcntl
import json
import os
import re
import stat
import tempfile
from pathlib import Path

PROFILE_VERSION = 1
MAX_PROFILE_BYTES = 64 * 1024
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,159}$")

CLOUD_PROVIDERS = {
    "groq": {
        "name": "GroqCloud",
        "base_url": "https://api.groq.com/openai/v1",
        "adapter": "openai_compatible",
        "auth": "bearer",
        "notes": "Model availability and free-tier limits vary by account and model.",
    },
    "openrouter": {
        "name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "adapter": "openai_compatible",
        "auth": "bearer",
        "notes": "Use an exact model ID; free model availability and quotas can change.",
    },
}


class ProviderProfileError(ValueError):
    """Raised when cloud provider profile storage is unsafe or invalid."""


def _safe_path(path):
    path = Path(path)
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ProviderProfileError("provider profile path must not contain symlinks")
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
        raise ProviderProfileError("provider profile directory must be private (0700)")
    return path, parent


def _validate_model(model):
    if not isinstance(model, str):
        raise ProviderProfileError("model identifier must be text")
    model = model.strip()
    if not MODEL_RE.fullmatch(model):
        raise ProviderProfileError("model identifier is invalid; use the exact provider model ID")
    return model


def _load(path):
    path = Path(path)
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ProviderProfileError("provider profile path must not contain symlinks")
    if not path.parent.exists():
        return {"version": PROFILE_VERSION, "profiles": {}}
    parent_info = path.parent.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700):
        raise ProviderProfileError("provider profile directory permissions are unsafe")
    if not path.exists():
        return {"version": PROFILE_VERSION, "profiles": {}}
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size <= 0 or info.st_size > MAX_PROFILE_BYTES):
        raise ProviderProfileError("provider profile file type, permissions, or size are unsafe")
    def no_duplicate_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ProviderProfileError("provider profile contains duplicate fields")
            result[key] = value
        return result

    try:
        document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_pairs)
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise ProviderProfileError("provider profile file is unreadable or malformed") from exc
    if (not isinstance(document, dict) or set(document) != {"version", "profiles"}
            or type(document.get("version")) is not int
            or document["version"] != PROFILE_VERSION
            or not isinstance(document.get("profiles"), dict)):
        raise ProviderProfileError("provider profile schema is unsupported")
    clean = {}
    for provider_id, profile in document["profiles"].items():
        if provider_id not in CLOUD_PROVIDERS or not isinstance(profile, dict):
            raise ProviderProfileError("provider profile contains an unsupported provider")
        expected = CLOUD_PROVIDERS[provider_id]
        if (set(profile) != {"provider_id", "mode", "base_url", "model", "adapter"}
                or profile.get("provider_id") != provider_id
                or profile.get("mode") != "cloud"
                or profile.get("base_url") != expected["base_url"]
                or profile.get("adapter") != expected["adapter"]):
            raise ProviderProfileError("provider profile metadata does not match the fixed provider catalog")
        clean[provider_id] = {
            "provider_id": provider_id,
            "mode": "cloud",
            "base_url": expected["base_url"],
            "model": _validate_model(profile.get("model")),
            "adapter": expected["adapter"],
        }
    return {"version": PROFILE_VERSION, "profiles": clean}


def _save(path, document):
    path, parent = _safe_path(path)
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > MAX_PROFILE_BYTES:
        raise ProviderProfileError("provider profile registry exceeds the size limit")
    lock_path = parent / "provider-profiles.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock_fd = os.open(str(lock_path), flags, 0o600)
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProviderProfileError("provider profile lock is not a regular file")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        fd, temp_name = tempfile.mkstemp(prefix="profiles.", suffix=".tmp", dir=str(parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, path)
            dir_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    except ProviderProfileError:
        raise
    except OSError as exc:
        raise ProviderProfileError("could not safely save provider profile registry") from exc
    finally:
        if "lock_fd" in locals():
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def save_cloud_profile(path, provider_id, model):
    if provider_id not in CLOUD_PROVIDERS:
        raise ProviderProfileError("cloud provider is not supported for profile setup")
    model = _validate_model(model)
    path, parent = _safe_path(path)
    lock_path = parent / "provider-profiles.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock_fd = os.open(str(lock_path), flags, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise ProviderProfileError("provider profile lock is not a regular file")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        current = _load(path)
        provider = CLOUD_PROVIDERS[provider_id]
        current["profiles"][provider_id] = {
            "provider_id": provider_id,
            "mode": "cloud",
            "base_url": provider["base_url"],
            "model": model,
            "adapter": provider["adapter"],
        }
        _write_locked(path, parent, current)
    except ProviderProfileError:
        raise
    except OSError as exc:
        raise ProviderProfileError("could not safely save provider profile") from exc
    finally:
        if "lock_fd" in locals():
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def _write_locked(path, parent, document):
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > MAX_PROFILE_BYTES:
        raise ProviderProfileError("provider profile registry exceeds the size limit")
    fd, temp_name = tempfile.mkstemp(prefix="profiles.", suffix=".tmp", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        dir_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def list_cloud_profiles(path):
    document = _load(path)
    return [
        {
            **profile,
            "name": CLOUD_PROVIDERS[provider_id]["name"],
            "credential_storage": "age_encrypted_vault (presence not inspected)",
        }
        for provider_id, profile in sorted(document["profiles"].items())
    ]


def get_cloud_profile(path, provider_id):
    document = _load(path)
    if provider_id not in document["profiles"]:
        raise ProviderProfileError("cloud provider profile is not configured")
    return dict(document["profiles"][provider_id])
