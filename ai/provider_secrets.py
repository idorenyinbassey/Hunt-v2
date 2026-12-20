"""Private, permission-restricted provider API-key storage.

Secrets are isolated from provider metadata and never accepted via argv. This
store is NOT encrypted at rest; device-level encryption remains recommended.
"""
import fcntl
import os
import stat
import tempfile
from pathlib import Path


class ProviderSecretError(ValueError):
    """Raised when provider secret storage is unsafe or invalid."""


def _reject_symlink_ancestors(path):
    for component in (path, *path.parents):
        if component.is_symlink():
            raise ProviderSecretError("provider secret path must not contain symlinks")


def _safe_parent(path):
    path = Path(path)
    parent = path.parent
    _reject_symlink_ancestors(parent)
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)
    if not parent.is_dir() or parent.is_symlink():
        raise ProviderSecretError("provider secret directory is unsafe")
    return path, parent


def _lock(parent):
    lock_path = parent / "provider-secret.lock"
    if lock_path.is_symlink():
        raise ProviderSecretError("provider secret lock must not be a symlink")
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def write_provider_secret(path, secret):
    """Atomically store a single-line secret in a mode-0600 file."""
    path, parent = _safe_parent(path)
    if not isinstance(secret, str):
        raise ProviderSecretError("provider API key must be text")
    secret = secret.strip()
    if not secret or len(secret.encode("utf-8")) > 8192 or any(c in secret for c in "\\r\\n\\x00"):
        raise ProviderSecretError("provider API key is empty, too large, or contains control separators")
    if path.is_symlink():
        raise ProviderSecretError("provider secret file must not be a symlink")
    lock_fd = _lock(parent)
    tmp_name = None
    try:
        if path.exists() and (not path.is_file() or path.stat().st_mode & 0o077):
            raise ProviderSecretError("existing provider secret file is unsafe")
        fd, tmp_name = tempfile.mkstemp(prefix="provider-secret.", suffix=".tmp", dir=str(parent))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(secret)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        dir_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise ProviderSecretError("could not safely store provider API key") from exc
    finally:
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def read_provider_secret(path):
    """Read a private provider secret; never print or log its value."""
    path = Path(path)
    _reject_symlink_ancestors(path.parent)
    if path.is_symlink() or not path.is_file():
        raise ProviderSecretError("provider secret file is missing or unsafe")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 8192:
            raise ProviderSecretError("provider secret file permissions or size are unsafe")
        secret = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ProviderSecretError("provider secret file is unreadable") from exc
    if not secret or any(c in secret for c in "\\r\\n\\x00"):
        raise ProviderSecretError("provider secret file contents are invalid")
    return secret


def clear_provider_secret(path):
    """Remove a provider secret without following symlinks."""
    path, parent = _safe_parent(path)
    if path.is_symlink():
        raise ProviderSecretError("provider secret file must not be a symlink")
    lock_fd = _lock(parent)
    try:
        if path.exists():
            if not path.is_file() or path.stat().st_mode & 0o077:
                raise ProviderSecretError("existing provider secret file is unsafe")
            path.unlink()
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def provider_secret_configured(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return False
    read_provider_secret(path)
    return True
