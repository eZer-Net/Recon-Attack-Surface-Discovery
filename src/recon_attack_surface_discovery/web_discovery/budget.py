"""Hard limits for a Web Discovery run.

Budgets are mandatory: even unlimited depths terminate against these
ceilings. Every value is finite; the budget is the last line of defense
against runaway crawls, not a scanning profile selector.
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional

from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryPolicy


class Budget:
    """Mutable accounting for one discovery run. Thread-safe enough for the
    sequential navigation loop (all charges happen on the crawler thread)."""

    def __init__(self, policy: WebDiscoveryPolicy):
        self.policy = policy
        self.requests_total = 0
        self.requests_per_host: Dict[str, int] = {}
        self.bytes_downloaded = 0
        self.deadline: Optional[float] = time.monotonic() + policy.time_limit
        self.exhausted: List[str] = []

    def _exhaust(self, reason: str) -> None:
        if reason not in self.exhausted:
            self.exhausted.append(reason)

    def request_allowed(self, host: str) -> Optional[str]:
        """Return None when a request may proceed, otherwise the stop reason."""
        if self.requests_total >= self.policy.max_requests:
            self._exhaust(f"request limit reached ({self.policy.max_requests})")
            return "budget-requests"
        if self.requests_per_host.get(host, 0) >= self.policy.max_requests_per_host:
            self._exhaust(f"per-host request limit reached ({self.policy.max_requests_per_host} on {host})")
            return "budget-per-host"
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self._exhaust(f"time limit reached ({self.policy.time_limit:g}s)")
            return "budget-time"
        return None

    def charge_request(self, host: str) -> None:
        self.requests_total += 1
        self.requests_per_host[host] = self.requests_per_host.get(host, 0) + 1

    def charge_bytes(self, count: int) -> bool:
        """Charge decoded bytes; False means the total budget is exhausted."""
        if count <= 0:
            return True
        self.bytes_downloaded += count
        if self.bytes_downloaded >= self.policy.max_total_bytes:
            self._exhaust(f"total data limit reached ({self.policy.max_total_bytes} bytes)")
            return False
        return True

    def time_exceeded(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def bytes_exhausted(self) -> bool:
        return self.bytes_downloaded >= self.policy.max_total_bytes

    def snapshot(self) -> Dict[str, int]:
        return {
            "requests": self.requests_total,
            "bytes": self.bytes_downloaded,
            "hosts-requested": len(self.requests_per_host),
        }
