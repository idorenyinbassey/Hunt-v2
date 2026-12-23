"""Provider-independent cloud request budget primitives.

This module does not perform network I/O, price requests, or enable cloud
inference. Callers must provide a trusted cost estimate when a cost ceiling
is configured. Unknown cost fails closed.
"""
from dataclasses import dataclass
import math


class RequestBudgetError(ValueError):
    """Raised when a request exceeds or cannot satisfy its configured budget."""


@dataclass(frozen=True)
class RequestBudgetPolicy:
    max_requests: int
    max_output_tokens: int
    timeout_seconds: float
    max_retries: int = 0
    max_estimated_cost: float = None

    def __post_init__(self):
        if isinstance(self.max_requests, bool) or not isinstance(self.max_requests, int) or self.max_requests < 1:
            raise RequestBudgetError("max_requests must be a positive integer")
        if isinstance(self.max_output_tokens, bool) or not isinstance(self.max_output_tokens, int) or self.max_output_tokens < 1:
            raise RequestBudgetError("max_output_tokens must be a positive integer")
        if (isinstance(self.timeout_seconds, bool)
                or not isinstance(self.timeout_seconds, (int, float))
                or not math.isfinite(self.timeout_seconds)
                or not 0 < self.timeout_seconds <= 300):
            raise RequestBudgetError("timeout_seconds must be greater than 0 and at most 300")
        if isinstance(self.max_retries, bool) or not isinstance(self.max_retries, int) or not 0 <= self.max_retries <= 3:
            raise RequestBudgetError("max_retries must be an integer between 0 and 3")
        if self.max_estimated_cost is not None:
            if (isinstance(self.max_estimated_cost, bool)
                    or not isinstance(self.max_estimated_cost, (int, float))
                    or not math.isfinite(self.max_estimated_cost)
                    or self.max_estimated_cost <= 0):
                raise RequestBudgetError("max_estimated_cost must be positive when configured")


class RequestBudget:
    """In-memory request counter and optional estimated-cost ceiling."""

    def __init__(self, policy):
        if not isinstance(policy, RequestBudgetPolicy):
            raise RequestBudgetError("a valid request budget policy is required")
        self.policy = policy
        self.requests_used = 0
        self.estimated_cost_reserved = 0.0

    def authorize_request(self, output_tokens, estimated_cost=None):
        """Reserve one request before transport setup; returns safe counters."""
        if (isinstance(output_tokens, bool) or not isinstance(output_tokens, int)
                or output_tokens < 1 or output_tokens > self.policy.max_output_tokens):
            raise RequestBudgetError("requested output tokens exceed the configured limit")
        if self.requests_used >= self.policy.max_requests:
            raise RequestBudgetError("request quota exhausted")

        ceiling = self.policy.max_estimated_cost
        if ceiling is not None:
            if (isinstance(estimated_cost, bool)
                    or not isinstance(estimated_cost, (int, float))
                    or not math.isfinite(estimated_cost)
                    or estimated_cost <= 0):
                raise RequestBudgetError("a trusted positive cost estimate is required")
            if self.estimated_cost_reserved + estimated_cost > ceiling:
                raise RequestBudgetError("estimated spending ceiling would be exceeded")
        elif estimated_cost is not None:
            if (isinstance(estimated_cost, bool)
                    or not isinstance(estimated_cost, (int, float))
                    or not math.isfinite(estimated_cost)
                    or estimated_cost < 0):
                raise RequestBudgetError("estimated cost is invalid")

        self.requests_used += 1
        if estimated_cost is not None:
            self.estimated_cost_reserved += float(estimated_cost)
        return {
            "requests_used": self.requests_used,
            "requests_remaining": self.policy.max_requests - self.requests_used,
            "estimated_cost_reserved": self.estimated_cost_reserved,
        }

    def retry_allowed(self, retry_number, error_class):
        """Permit only bounded retries for explicitly transient error classes."""
        if (isinstance(retry_number, bool) or not isinstance(retry_number, int)
                or retry_number < 1 or retry_number > self.policy.max_retries):
            return False
        return error_class in {"connect_timeout", "connection_reset", "http_429", "http_502", "http_503", "http_504"}
