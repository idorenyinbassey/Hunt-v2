#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
python3 - "$ROOT/ai/request_budget.py" <<'PY'
import importlib.util
import pathlib
import sys

spec = importlib.util.spec_from_file_location("request_budget_test", pathlib.Path(sys.argv[1]))
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

Policy = module.RequestBudgetPolicy
Budget = module.RequestBudget
Error = module.RequestBudgetError

policy = Policy(max_requests=2, max_output_tokens=1024, timeout_seconds=20, max_retries=2)
budget = Budget(policy)
first = budget.authorize_request(512)
assert first["requests_used"] == 1 and first["requests_remaining"] == 1
second = budget.authorize_request(1024)
assert second["requests_used"] == 2 and second["requests_remaining"] == 0

for tokens in (0, 1025, True, "100"):
    try:
        Budget(policy).authorize_request(tokens)
    except Error:
        pass
    else:
        raise AssertionError("invalid token request accepted")

try:
    budget.authorize_request(1)
except Error:
    pass
else:
    raise AssertionError("request quota exhaustion was not enforced")

for bad_timeout in (0, -1, 301, float("inf"), float("-inf"), float("nan")):
    try:
        Policy(1, 10, bad_timeout)
    except Error:
        pass
    else:
        raise AssertionError("invalid/non-finite request timeout accepted")

for kwargs in (
    {"max_requests": 0, "max_output_tokens": 10, "timeout_seconds": 1},
    {"max_requests": 1, "max_output_tokens": 0, "timeout_seconds": 1},
    {"max_requests": 1, "max_output_tokens": 10, "timeout_seconds": 0},
    {"max_requests": 1, "max_output_tokens": 10, "timeout_seconds": 1, "max_retries": 4},
):
    try:
        Policy(**kwargs)
    except Error:
        pass
    else:
        raise AssertionError("unsafe policy accepted")

cost_policy = Policy(3, 100, 10, max_estimated_cost=1.0)
cost_budget = Budget(cost_policy)
try:
    cost_budget.authorize_request(10)
except Error:
    pass
else:
    raise AssertionError("unknown cost must fail closed when ceiling is configured")
for bad_cost in (float("nan"), float("inf"), float("-inf")):
    for configured_policy in (cost_policy,):
        try:
            Budget(configured_policy).authorize_request(10, estimated_cost=bad_cost)
        except Error:
            pass
        else:
            raise AssertionError("non-finite cost estimate must fail closed")
    try:
        Policy(3, 100, 10, max_estimated_cost=bad_cost)
    except Error:
        pass
    else:
        raise AssertionError("non-finite cost ceiling must be rejected")

cost_budget.authorize_request(10, estimated_cost=0.6)
try:
    cost_budget.authorize_request(10, estimated_cost=0.5)
except Error:
    pass
else:
    raise AssertionError("spending ceiling was exceeded")

retry_budget = Budget(Policy(3, 100, 10, max_retries=2))
assert retry_budget.retry_allowed(1, "http_429")
assert retry_budget.retry_allowed(2, "connection_reset")
assert not retry_budget.retry_allowed(3, "http_429")
assert not retry_budget.retry_allowed(1, "authentication_error")
assert not retry_budget.retry_allowed(1, "unknown")

print("HUNT AI request budget tests passed")
PY
