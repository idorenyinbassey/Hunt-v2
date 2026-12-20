"""Passphrase-encrypted provider credential vault backed by age.

The passphrase is collected by age from its controlling terminal, never by
HUNT and never through argv or environment variables. Decrypted credentials
are held only for the current operation; there is no persistent unlock cache.
"""
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

MAX_VAULT_BYTES = 64 * 1024
MAX_SECRET_BYTES = 8192
PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")


class ProviderVaultError(ValueError):
    """Raised when the encrypted provider vault cannot be used safely."""


def _trusted_age():
    candidates = (
        Path("/usr/bin/age"),
        Path("/bin/age"),
        Path("/data/data/com.termux/files/usr/bin/age"),
    )
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            if resolved.is_file() and os.access(resolved, os.X_OK):
                return str(resolved)
        except OSError:
            continue
    raise ProviderVaultError(
        "age encryption tool is unavailable at a trusted installation path; refusing plaintext fallback"
    )


def _reject_symlink_ancestors(path):
    for component in (Path(path), *Path(path).parents):
        if component.is_symlink():
            raise ProviderVaultError("provider vault path must not contain symlinks")


def _safe_parent(path):
    path = Path(path)
    parent = path.parent
    _reject_symlink_ancestors(parent)
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
        raise ProviderVaultError("provider vault directory must be a private directory")
    return path, parent


def _lock(parent):
    lock_path = parent / "provider-vault.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = None
    try:
        fd = os.open(str(lock_path), flags, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProviderVaultError("provider vault lock is not a regular file")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except ProviderVaultError:
        if fd is not None:
            os.close(fd)
        raise
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        raise ProviderVaultError("could not safely lock provider vault") from exc


def _age_env():
    # Do not pass unrelated application environment variables to age.
    env = {}
    for name in ("HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TERM"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


def _validate_provider_id(provider_id):
    if not isinstance(provider_id, str) or not PROVIDER_ID_RE.fullmatch(provider_id):
        raise ProviderVaultError("provider identifier is invalid")
    return provider_id


def _validate_secret(secret):
    if not isinstance(secret, str):
        raise ProviderVaultError("provider API key must be text")
    secret = secret.strip()
    if (not secret or len(secret.encode("utf-8")) > MAX_SECRET_BYTES
            or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in secret)):
        raise ProviderVaultError("provider API key is empty, too large, or contains control characters")
    return secret


def _decode_vault(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_VAULT_BYTES:
        raise ProviderVaultError("decrypted provider vault is empty or exceeds the size limit")

    def no_duplicate_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ProviderVaultError("provider vault contains duplicate fields")
            result[key] = value
        return result

    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_pairs)
    except (UnicodeError, ValueError, TypeError) as exc:
        raise ProviderVaultError("decrypted provider vault is malformed") from exc
    if (not isinstance(document, dict) or set(document) != {"version", "credentials"}
            or type(document.get("version")) is not int or document.get("version") != 1
            or not isinstance(document.get("credentials"), dict)):
        raise ProviderVaultError("provider vault schema is unsupported")
    credentials = {}
    for provider_id, secret in document["credentials"].items():
        _validate_provider_id(provider_id)
        credentials[provider_id] = _validate_secret(secret)
    return credentials


def _decrypt(path):
    age = _trusted_age()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = None
    try:
        fd = os.open(str(path), flags)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size <= 0 or info.st_size > MAX_VAULT_BYTES):
            raise ProviderVaultError("provider vault file type, permissions, or size are unsafe")
        with os.fdopen(fd, "rb") as source:
            fd = None
            result = subprocess.run(
                [age, "-d"],
                stdin=source,
                stdout=subprocess.PIPE,
                stderr=None,
                env=_age_env(),
                timeout=120,
                check=False,
            )
    except ProviderVaultError:
        raise
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProviderVaultError("provider vault decryption could not complete") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if result.returncode != 0:
        raise ProviderVaultError("provider vault unlock failed; wrong passphrase or damaged ciphertext")
    if len(result.stdout) > MAX_VAULT_BYTES:
        raise ProviderVaultError("decrypted provider vault exceeds the size limit")
    return _decode_vault(result.stdout)


def _encrypt(path, credentials):
    age = _trusted_age()
    payload = json.dumps(
        {"version": 1, "credentials": credentials},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(payload) > MAX_VAULT_BYTES:
        raise ProviderVaultError("provider vault exceeds the size limit")
    try:
        result = subprocess.run(
            [age, "-p"],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=None,
            env=_age_env(),
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProviderVaultError("provider vault encryption could not complete") from exc
    if result.returncode != 0 or not result.stdout.startswith(b"age-encryption.org/"):
        raise ProviderVaultError("age encryption failed; existing vault was not replaced")
    if len(result.stdout) > MAX_VAULT_BYTES:
        raise ProviderVaultError("encrypted provider vault exceeds the size limit")

    fd = None
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix="provider-vault.", suffix=".tmp", dir=str(path.parent))
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(result.stdout)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise ProviderVaultError("could not atomically save encrypted provider vault") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _check_existing(path):
    path = Path(path)
    if path.parent.is_symlink() or path.is_symlink():
        raise ProviderVaultError("provider vault path must not contain symlinks")
    if not path.parent.exists():
        return False
    try:
        parent_info = path.parent.stat()
        if not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700:
            raise ProviderVaultError("provider vault directory permissions are unsafe")
        if not path.exists():
            return False
        info = path.lstat()
    except ProviderVaultError:
        raise
    except OSError as exc:
        raise ProviderVaultError("provider vault file cannot be inspected") from exc
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size <= 0 or info.st_size > MAX_VAULT_BYTES):
        raise ProviderVaultError("provider vault file type, permissions, or size are unsafe")
    return True


def set_provider_credential(path, provider_id, secret):
    path, parent = _safe_parent(path)
    provider_id = _validate_provider_id(provider_id)
    secret = _validate_secret(secret)
    lock_fd = _lock(parent)
    try:
        credentials = _decrypt(path) if _check_existing(path) else {}
        credentials[provider_id] = secret
        _encrypt(path, credentials)
        os.chmod(path, 0o600)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def get_provider_credential(path, provider_id):
    path = Path(path)
    _reject_symlink_ancestors(path.parent)
    provider_id = _validate_provider_id(provider_id)
    try:
        parent_info = path.parent.stat()
    except OSError as exc:
        raise ProviderVaultError("provider vault directory is unavailable") from exc
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700:
        raise ProviderVaultError("provider vault directory permissions are unsafe")
    lock_fd = _lock(path.parent)
    try:
        if not _check_existing(path):
            raise ProviderVaultError("encrypted provider vault is not configured")
        credentials = _decrypt(path)
        if provider_id not in credentials:
            raise ProviderVaultError("no credential is stored for the selected provider")
        # Python cannot guarantee erasure of immutable string copies. Callers
        # retain this value only for the active operation and never persist it.
        return credentials[provider_id]
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def remove_provider_credential(path, provider_id):
    path, parent = _safe_parent(path)
    provider_id = _validate_provider_id(provider_id)
    lock_fd = _lock(parent)
    try:
        if not _check_existing(path):
            raise ProviderVaultError("encrypted provider vault is not configured")
        credentials = _decrypt(path)
        if provider_id not in credentials:
            raise ProviderVaultError("no credential is stored for the selected provider")
        del credentials[provider_id]
        if credentials:
            _encrypt(path, credentials)
        else:
            path.unlink()
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def vault_status(path):
    path = Path(path)
    _reject_symlink_ancestors(path.parent)
    if not _check_existing(path):
        return {"configured": False, "locked": True, "encrypted": True, "provider_ids": []}
    return {"configured": True, "locked": True, "encrypted": True, "provider_ids": []}


def verify_vault_unlock(path):
    """Verify the passphrase and ciphertext, then discard the decrypted mapping."""
    path = Path(path)
    _reject_symlink_ancestors(path.parent)
    try:
        parent_info = path.parent.stat()
    except OSError as exc:
        raise ProviderVaultError("provider vault directory is unavailable") from exc
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700:
        raise ProviderVaultError("provider vault directory permissions are unsafe")
    lock_fd = _lock(path.parent)
    try:
        if not _check_existing(path):
            raise ProviderVaultError("encrypted provider vault is not configured")
        credentials = _decrypt(path)
        provider_ids = sorted(credentials)
        credentials.clear()
        return provider_ids
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
