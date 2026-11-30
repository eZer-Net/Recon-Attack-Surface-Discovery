"""Core domain models: run configuration and normalized assets.

Plain frozen dataclasses — no ORM, no external serialization framework.
Every consumer (input, discovery, graph, reporting) shares these types;
payload dictionaries stay at the reporting boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

DEFAULT_PORTS = [
    22, 25, 53, 80, 81, 110, 143, 443, 444, 465, 587, 631, 993, 995,
    3306, 3389, 5432, 6379, 7001, 7443, 8000, 8008, 8080, 8081, 8443,
    8888, 9000, 9443,
]


@dataclass(frozen=True)
class NormalizedAsset:
    target: str
    target_type: str
    scan_host: str
    notes: str = ""
    target_ip: Optional[str] = None
    # Every resolved address (IPv4 + IPv6). target_ip keeps the first value
    # for backward compatibility with legacy consumers.
    target_ips: Tuple[str, ...] = ()


@dataclass(frozen=True)
class RunConfig:
    ports: List[int]
    full_scan: bool = False
    dns_bruteforce_profile: str = "disabled"
    dns_wordlist_path: Optional[str] = None
    status_codes: Optional[List[int]] = None
    port_states: str = "open"
    # Web asset discovery: single standard policy, only the two navigation
    # depths are configurable. None means "unlimited" (still bounded by
    # hard budgets inside the discovery service).
    web_discovery: bool = True
    web_page_depth: Optional[int] = 5
    web_artifact_depth: Optional[int] = 1
    # Web-crawl seed admission: None keeps the standard 2xx/3xx admission;
    # an explicit list admits exactly those status codes (100-599).
    seed_status_codes: Optional[List[int]] = None
    # Wildcard-DNS-resolved discovery candidates: demoted to unresolved
    # observations by default; True restores annotate-and-probe behavior.
    allow_wildcard_candidates: bool = False

    @property
    def ports_csv(self) -> str:
        return "-" if self.full_scan else ",".join(str(port) for port in self.ports)

    @property
    def ports_display(self) -> str:
        if self.full_scan:
            return "full scan (1-65535)"
        text = self.ports_csv
        if len(text) <= 96:
            return text
        return text[:93] + "..."

    @property
    def status_filter_display(self) -> str:
        if self.status_codes is None:
            return "all"
        selected = set(self.status_codes)
        classes = [f"{hundred}xx" for hundred in range(1, 6) if set(range(hundred * 100, hundred * 100 + 100)).issubset(selected)]
        if classes and selected == set().union(*(set(range(int(item[0]) * 100, int(item[0]) * 100 + 100)) for item in classes)):
            return " ".join(classes)
        return ",".join(str(code) for code in self.status_codes)

    @property
    def dns_bruteforce_enabled(self) -> bool:
        return self.dns_bruteforce_profile != "disabled"

    @property
    def web_page_depth_display(self) -> str:
        return "unlimited" if self.web_page_depth is None else str(self.web_page_depth)

    @property
    def web_artifact_depth_display(self) -> str:
        return "unlimited" if self.web_artifact_depth is None else str(self.web_artifact_depth)
