"""Data contracts for the Web Discovery service.

Plain frozen dataclasses: no ORM, no external serialization framework.
Everything converts to JSON-ready dicts at the boundary (observations.py
and the orchestrator stage) so the pipeline report stays deterministic.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

@dataclass(frozen=True)
class Seed:
    """An explicitly permitted starting endpoint for web discovery.

    Seeds come from validated sources only: hosts that answered HTTPX with a
    2xx/3xx status during standardization, plus OSINT URLs that already
    belong to the target scope. A seed is a permission, not a guess.
    """

    url: str
    host: str
    source_type: str = "validated-httpx"
    source_url: Optional[str] = None


@dataclass(frozen=True)
class FetchRequest:
    """One HTTP request as issued by the transport (redirects handled outside)."""

    url: str
    purpose: str  # "navigation" | "artifact"
    resource_kind: str  # classification.ResourceKind value
    referer: Optional[str] = None
    connect_host: str = ""  # verified connect address (pinned for http and https)
    port: int = 0
    host_header: Optional[str] = None  # Host override for pinned connections
    is_seed: bool = False
    # Verified addresses of the target host. The transport verifies the
    # actual socket peer against this list BEFORE the request is sent; a
    # mismatch aborts the request (nothing reaches the network).
    expected_addresses: Tuple[str, ...] = ()
    # Budget gate for the transport's transparent internal resend: called
    # BEFORE a repeated request goes to the wire; a non-None return value
    # (the budget stop reason) prevents the re-send entirely.
    retry_guard: Optional[Callable[[], Optional[str]]] = None


@dataclass
class FetchResponse:
    """Structured single-hop HTTP response.

    The model separates "a response was received" (status is not None) from
    "the body was processed completely" (complete). Multiple header values
    are preserved; header_values() returns them in wire order.
    """

    request_url: str
    response_url: str
    method: str
    status: Optional[int]
    http_version: Optional[str]
    headers: List[Tuple[str, str]] = field(default_factory=list)
    content_type: str = ""
    media_type: str = ""
    charset: Optional[str] = None
    body: bytes = b""
    text: Optional[str] = None
    complete: bool = False
    redirect_target: Optional[str] = None
    tls: Optional[Dict[str, str]] = None
    stop_reason: Optional[str] = None
    decoded_size: int = 0
    decode_errors: int = 0
    error: Optional[str] = None
    # Actual socket peer of this single hop (IPv4/IPv6 literal). Used to
    # verify the pre-connect DNS decision against the real connection.
    peer_address: Optional[str] = None
    wire_attempts: int = 0  # actual HTTP request calls, including internal retries

    def header_values(self, name: str) -> List[str]:
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]

    def header(self, name: str) -> Optional[str]:
        values = self.header_values(name)
        return values[0] if values else None


@dataclass(frozen=True)
class AssetCandidate:
    """A hostname worth a standard DNS check — never an automatic asset."""

    value: str
    kind: str  # "domain" | "subdomain"
    source_type: str
    source_url: Optional[str]
    discovery_method: str
    page_depth: Optional[int]
    artifact_depth: Optional[int]

    def as_asset_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "type": self.kind,
            "notes": f"web-discovery; via {self.discovery_method}",
        }


@dataclass(frozen=True)
class Observation:
    """One address-shaped finding with full provenance (report contract §12)."""

    value: str
    kind: str
    source_url: Optional[str]
    source_type: str
    discovery_method: str
    page_depth: Optional[int]
    artifact_depth: Optional[int]
    scope_status: str
    validation_status: str
    classification_reason: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "source-url": self.source_url,
            "source-type": self.source_type,
            "discovery-method": self.discovery_method,
            "page-depth": self.page_depth,
            "artifact-depth": self.artifact_depth,
            "scope-status": self.scope_status,
            "validation-status": self.validation_status,
            "classification-reason": self.classification_reason,
        }


@dataclass
class WebDiscoveryPolicy:
    """The single standard Web Discovery profile.

    Values follow the reference implementation where applicable (§11.1).
    There are deliberately no scan profiles: the stage is either on with
    this policy or disabled entirely. Depths may be unlimited (None) but
    the hard budget always applies.
    """

    page_depth: Optional[int] = 5
    artifact_depth: Optional[int] = 1
    max_redirects: int = 5
    connect_timeout: float = 10.0
    read_timeout: float = 30.0
    request_pause: float = 0.5
    # Upper bound for honouring a server's Retry-After on HTTP 429; the
    # engine never sleeps longer than this on the first rate-limit hit.
    # When the server demands a longer wait, the origin is blocked for the
    # pass instead of re-sending before the deadline.
    rate_limit_max_wait: float = 15.0
    # Lifetime of verified DNS answers inside the scope guard. A long run
    # re-resolves a host after this many seconds instead of trusting a
    # potentially stale answer forever.
    dns_cache_ttl: float = 300.0
    max_artifact_size: int = 15 * 1024 * 1024
    max_total_bytes: int = 128 * 1024 * 1024
    max_requests: int = 400
    max_requests_per_host: int = 100
    max_queue: int = 5000
    max_candidates: int = 500
    references_per_artifact: int = 5000
    time_limit: float = 900.0
    max_records: int = 2000
    json_walk_depth: int = 6
    json_walk_nodes: int = 2000
    sitemap_max_index_depth: int = 3
    user_agent: str = "recon-attack-surface-discovery-web-discovery/2.2"
    ca_bundle: Optional[str] = None
    proxies: Optional[Dict[str, str]] = None
    # Standard policy talks to the default ports only; validated seeds on
    # non-standard ports (e.g. httpx-confirmed service ports) extend this
    # per scheme. Values may be an int or a list of ints.
    allowed_ports: Dict[str, Any] = field(default_factory=lambda: {"http": [80], "https": [443]})
    def display(self) -> Dict[str, str]:
        def fmt(value: Optional[int]) -> str:
            return "unlimited" if value is None else str(value)

        return {
            "page-depth": fmt(self.page_depth),
            "artifact-depth": fmt(self.artifact_depth),
            "max-redirects": str(self.max_redirects),
            "request-pause": f"{self.request_pause:g}s",
            "max-requests": str(self.max_requests),
            "max-requests-per-host": str(self.max_requests_per_host),
            "max-artifact-size": str(self.max_artifact_size),
            "max-total-bytes": str(self.max_total_bytes),
            "time-limit": f"{self.time_limit:g}s",
        }


@dataclass
class WebDiscoveryResult:
    """Everything the stage needs to merge back into the pipeline."""

    candidates: List[AssetCandidate] = field(default_factory=list)
    observations: List[Observation] = field(default_factory=list)
    observed_ips: List[Observation] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    coverage_limits: List[str] = field(default_factory=list)
    serialized_observations: Dict[str, Any] = field(default_factory=dict)
    # UI-only, not serialized into the pipeline or import JSON.
    page_summaries: List[Any] = field(default_factory=list)
