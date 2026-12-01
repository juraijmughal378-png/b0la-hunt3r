"""Scope guard: the first and last word on what may be tested.

A target is testable only if it is on the allowlist. The default allowlist is
local lab targets (OWASP crAPI / Juice Shop on localhost). Anything else must
be added explicitly by the operator, who is responsible for authorisation.
The guard runs before any network traffic is generated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class OutOfScopeError(Exception):
    """Raised when a target is not on the allowlist."""


@dataclass
class Scope:
    allowed_hosts: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWED_HOSTS))

    def check(self, target: str) -> str:
        """Return the normalised target URL, or raise OutOfScopeError."""
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = (parsed.hostname or "").lower()
        if host not in self.allowed_hosts:
            raise OutOfScopeError(
                f"Target host '{host}' is not in scope. "
                "B0LA-HUNT3R only tests allowlisted targets (default: local labs). "
                "Add the host to the scope allowlist only if you own the target "
                "or hold written authorisation to test it."
            )
        return target
