#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
python3 - "$ROOT/ai" "$TMP" <<'PY'
import concurrent.futures
import os
import pathlib
import sqlite3
import stat
import sys

sys.path.insert(0, sys.argv[1])
from request_budget import RequestBudgetPolicy
from persistent_budget import PersistentBudgetError, reserve_persistent_request

root = pathlib.Path(sys.argv[2])
db = root / "budget.sqlite3"
policy = RequestBudgetPolicy(max_requests=3, max_output_tokens=100,
                             timeout_seconds=20, max_retries=0,
                             max_estimated_cost=1.0)
first = reserve_persistent_request(db, "cloud-global", "2026-12", policy, 50, 0.2)
assert first["requests_used"] == 1 and first["estimated_cost_reserved"] == 0.2
assert stat.S_IMODE(db.stat().st_mode) == 0o600

# A fresh function call/process sees the same durable counters.
second = reserve_persistent_request(db, "cloud-global", "2026-12", policy, 50, 0.3)
assert second["requests_used"] == 2 and second["estimated_cost_reserved"] == 0.5

# Monthly period and scope are independent buckets.
other = reserve_persistent_request(db, "cloud-global", "2027-01", policy, 50, 0.1)
assert other["requests_used"] == 1

# Cost and request limits fail closed without changing prior counters.
for cost in (None, 0, -1, float("nan"), float("inf")):
    try:
        reserve_persistent_request(db, "cloud-global", "2026-12", policy, 50, cost)
    except PersistentBudgetError:
        pass
    else:
        raise AssertionError("invalid/unknown cost was accepted with a cost ceiling")

try:
    reserve_persistent_request(db, "cloud-global", "2026-12", policy, 50, 0.6)
except PersistentBudgetError as exc:
    assert "spending ceiling" in str(exc)
else:
    raise AssertionError("spending ceiling was exceeded")

# Concurrent reservations cannot oversubscribe the same quota.
concurrent_db = root / "concurrent.sqlite3"
concurrent_policy = RequestBudgetPolicy(max_requests=5, max_output_tokens=20,
                                        timeout_seconds=10)
def reserve(_):
    try:
        reserve_persistent_request(concurrent_db, "global", "2026-12",
                                   concurrent_policy, 10)
        return True
    except PersistentBudgetError:
        return False
with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
    results = list(pool.map(reserve, range(20)))
assert sum(results) == 5, sum(results)

# No provider keys, evidence, targets, prompts or response fields are stored.
with sqlite3.connect(db) as connection:
    columns = {row[1] for row in connection.execute("PRAGMA table_info(budget_reservations)")}
    assert columns == {"scope", "period", "requests", "estimated_cost"}
    rows = connection.execute("SELECT * FROM budget_reservations").fetchall()
    assert len(rows) == 2

# Unsafe identifiers, permissions, symlinks and schema fail closed.
for scope, period in (("../escape", "2026-12"), ("global", "2026-13")):
    try:
        reserve_persistent_request(db, scope, period, policy, 1)
    except PersistentBudgetError:
        pass
    else:
        raise AssertionError("unsafe scope/period accepted")

bad_parent = root / "open"
bad_parent.mkdir(mode=0o755)
os.chmod(bad_parent, 0o755)
try:
    reserve_persistent_request(bad_parent / "ledger.db", "global", "2026-12",
                               concurrent_policy, 1)
except PersistentBudgetError:
    pass
else:
    raise AssertionError("unsafe parent permissions accepted")

target = root / "target.db"
target.write_bytes(b"")
os.chmod(target, 0o600)
link = root / "link.db"
link.symlink_to(target)
try:
    reserve_persistent_request(link, "global", "2026-12", concurrent_policy, 1)
except PersistentBudgetError:
    pass
else:
    raise AssertionError("symlinked ledger accepted")

corrupt = root / "corrupt.db"
corrupt.write_bytes(b"not a sqlite database")
os.chmod(corrupt, 0o600)
try:
    reserve_persistent_request(corrupt, "global", "2026-12", concurrent_policy, 1)
except PersistentBudgetError:
    pass
else:
    raise AssertionError("corrupt ledger accepted")

print("HUNT AI persistent provider budget tests passed")
PY
