"""Provenance ledger for Web Discovery observations.

Deduplicates by (kind, value), keeps the first provenance, counts every
exclusion with a reason, and serializes a compact bounded catalog. Session
cookies and raw exception text never enter the ledger.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.web_discovery import normalization
from recon_attack_surface_discovery.web_discovery.contracts import Observation

DEFAULT_MAX_RECORDS = 2000


class ObservationLedger:
    def __init__(self, max_records: int = DEFAULT_MAX_RECORDS):
        self.max_records = max_records
        self._observations: List[Observation] = []
        self._index: Dict[Tuple[str, str], int] = {}
        self.excluded: Counter = Counter()
        self.duplicates = 0

    def add(self, observation: Observation) -> bool:
        """Register an observation; False when an identical (kind, value)
        was already recorded (the first provenance wins).

        Identity is case-insensitive for schemes and hosts only: URL paths
        stay case-sensitive because /Admin and /admin are distinct
        resources on most servers."""
        key = (observation.kind, normalization.dedup_identity(observation.value))
        if key in self._index:
            self.duplicates += 1
            return False
        if len(self._observations) >= self.max_records:
            self.excluded["catalog-limit"] += 1
            return False
        self._index[key] = len(self._observations)
        self._observations.append(observation)
        return True

    def record_exclusion(self, reason: str, count: int = 1) -> None:
        if count > 0:
            self.excluded[reason] += count

    @property
    def observations(self) -> List[Observation]:
        return list(self._observations)

    def count(self, kind: Optional[str] = None) -> int:
        if kind is None:
            return len(self._observations)
        return sum(1 for item in self._observations if item.kind == kind)

    def serialize(self) -> Dict[str, Any]:
        records = [item.as_dict() for item in self._observations]
        return {
            "observations": records,
            "total-unique": len(records),
            "truncated": self.excluded.get("catalog-limit", 0) > 0,
            "excluded": dict(sorted(self.excluded.items())),
            "duplicates": self.duplicates,
        }

    def relevant_url_count(self) -> int:
        """Navigation URLs and API references form the 'relevant URLs' stat."""
        kinds = {"navigation-url", "api-reference"}
        return sum(1 for item in self._observations if item.kind in kinds)
