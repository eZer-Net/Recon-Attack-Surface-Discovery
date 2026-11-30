"""Central target-scope authority.

Boundary-aware membership for one target domain: api.example.com is
inside example.com, notexample.com is not. The same decision must come
from the same authority everywhere — orchestrator admissions and the
web-discovery ScopeGuard share this instance through dependency
injection (``ScopeGuard(host_membership=scope.contains_host)``).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ScopeDenial:
    """One recorded admission refusal (diagnostics only)."""

    host: str
    purpose: str


class TargetScope:
    """The single membership authority for one target domain.

    Membership is a pure boundary computation. Denials are recorded here
    as structured diagnostics; the pipeline report keeps its existing
    scope-admission sections (behavioral compatibility), this ledger is
    the shared source for events and architectural checks.
    """

    def __init__(self, target_domain: str):
        self.target_domain = str(target_domain or "").strip().lower().rstrip(".")
        self._denials: List[ScopeDenial] = []
        self._denial_index: Dict[str, ScopeDenial] = {}

    def contains_host(self, host: str) -> bool:
        """Boundary-aware membership: exact match or true subdomain."""
        normalized = str(host or "").strip().lower().rstrip(".")
        target = self.target_domain
        if not normalized or not target:
            return False
        return normalized == target or normalized.endswith("." + target)

    def deny(self, host: str, purpose: str) -> ScopeDenial:
        """Record one admission refusal; duplicates collapse."""
        normalized = str(host or "").strip().lower().rstrip(".")
        key = f"{purpose}:{normalized}"
        denial = self._denial_index.get(key)
        if denial is None:
            denial = ScopeDenial(host=normalized, purpose=str(purpose or "").strip())
            self._denial_index[key] = denial
            self._denials.append(denial)
        return denial

    def admission_diagnostics(self) -> List[ScopeDenial]:
        """Every recorded denial in first-seen order."""
        return list(self._denials)

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"TargetScope({self.target_domain!r}, denials={len(self._denials)})"
