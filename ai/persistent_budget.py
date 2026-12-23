"""Durable, local-only provider request budget reservations.

This module stores aggregate counters only. It never stores provider keys,
evidence, prompts, target identifiers, or response content. It performs no I/O
to provider endpoints and does not enable cloud inference.
"""
import math
import os
from pathlib import Path
import re
import sqlite3
import stat

from request_budget import RequestBudgetError, RequestBudgetPolicy


class PersistentBudgetError(ValueError):
    """Raised when durable budget reservation cannot be safely completed."""


_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_PERIOD_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])$")
_MAX_DB_BYTES = 1024 * 1024
_SCHEMA_VERSION = 1


def _validate_location(database_path):
    path = Path(database_path)
    if not path.is_absolute():
        raise PersistentBudgetError("budget ledger path must be absolute")
    # Reject symlinks in every existing path component, not just the leaf.
    for item in (path, *path.parents):
        if item.is_symlink():
            raise PersistentBudgetError("budget ledger path must not contain symlinks")
    parent = path.parent
    try:
        parent_info = parent.stat()
    except OSError:
        raise PersistentBudgetError("budget ledger parent directory is unavailable") from None
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_IMODE(parent_info.st_mode) != 0o700:
        raise PersistentBudgetError("budget ledger parent directory must have 0700 permissions")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise PersistentBudgetError("budget ledger must be a regular 0600 file")
        if info.st_size > _MAX_DB_BYTES:
            raise PersistentBudgetError("budget ledger exceeds the 1 MiB size limit")
    return path


def _connect(path):
    try:
        if not path.exists():
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        connection = sqlite3.connect(str(path), timeout=5.0, isolation_level=None)
        os.chmod(path, 0o600)
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA busy_timeout=5000")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS budget_reservations ("
                "scope TEXT NOT NULL, period TEXT NOT NULL, "
                "requests INTEGER NOT NULL CHECK(requests >= 0), "
                "estimated_cost REAL NOT NULL CHECK(estimated_cost >= 0), "
                "PRIMARY KEY(scope, period))"
            )
            connection.execute("PRAGMA user_version=1")
        elif version != _SCHEMA_VERSION:
            raise PersistentBudgetError("budget ledger schema version is unsupported")
        check = connection.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise PersistentBudgetError("budget ledger integrity check failed")
        return connection
    except PersistentBudgetError:
        try:
            connection.close()
        except (UnboundLocalError, AttributeError):
            pass
        raise
    except (OSError, sqlite3.Error, ValueError):
        try:
            connection.close()
        except (UnboundLocalError, AttributeError):
            pass
        raise PersistentBudgetError("budget ledger could not be opened safely") from None


def reserve_persistent_request(database_path, scope, period, policy,
                               output_tokens, estimated_cost=None):
    """Atomically reserve one request before provider transport is initialized."""
    if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
        raise PersistentBudgetError("budget scope identifier is invalid")
    if not isinstance(period, str) or not _PERIOD_RE.fullmatch(period):
        raise PersistentBudgetError("budget period must be a UTC YYYY-MM month")
    if not isinstance(policy, RequestBudgetPolicy):
        raise PersistentBudgetError("a valid request budget policy is required")
    if (isinstance(output_tokens, bool) or not isinstance(output_tokens, int)
            or output_tokens < 1 or output_tokens > policy.max_output_tokens):
        raise PersistentBudgetError("requested output tokens exceed the configured limit")
    if policy.max_estimated_cost is not None:
        if (isinstance(estimated_cost, bool) or not isinstance(estimated_cost, (int, float))
                or not math.isfinite(estimated_cost) or estimated_cost <= 0):
            raise PersistentBudgetError("a trusted positive cost estimate is required")
    elif estimated_cost is not None:
        if (isinstance(estimated_cost, bool) or not isinstance(estimated_cost, (int, float))
                or not math.isfinite(estimated_cost) or estimated_cost < 0):
            raise PersistentBudgetError("estimated cost is invalid")

    path = _validate_location(database_path)
    connection = _connect(path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT requests, estimated_cost FROM budget_reservations "
            "WHERE scope=? AND period=?", (scope, period)
        ).fetchone()
        requests, reserved = row if row else (0, 0.0)
        if requests >= policy.max_requests:
            raise PersistentBudgetError("persistent request quota exhausted")
        next_reserved = reserved + (float(estimated_cost) if estimated_cost is not None else 0.0)
        if policy.max_estimated_cost is not None and next_reserved > policy.max_estimated_cost:
            raise PersistentBudgetError("persistent estimated spending ceiling would be exceeded")
        connection.execute(
            "INSERT INTO budget_reservations(scope, period, requests, estimated_cost) "
            "VALUES(?, ?, ?, ?) ON CONFLICT(scope, period) DO UPDATE SET "
            "requests=excluded.requests, estimated_cost=excluded.estimated_cost",
            (scope, period, requests + 1, next_reserved),
        )
        connection.execute("COMMIT")
        os.chmod(path, 0o600)
        return {
            "requests_used": requests + 1,
            "requests_remaining": policy.max_requests - requests - 1,
            "estimated_cost_reserved": next_reserved,
        }
    except PersistentBudgetError:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    except (OSError, sqlite3.Error):
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise PersistentBudgetError("persistent budget reservation failed closed") from None
    finally:
        connection.close()
