"""Web asset discovery: address extraction from permitted web resources.

The package owns discovery of address data through allowed web pages and
their artifacts (JavaScript, JSON, CSS, source maps, robots.txt, sitemap).
It performs static analysis only — no code execution, no form submission,
no technology fingerprinting, no vulnerability checks.

Layout:
    contracts.py     data contracts shared across the package
    budget.py        hard limits: requests, bytes, time, queue, candidates
    scope.py         the single permission authority for network access
    normalization.py canonical URL/host handling and dedup keys
    classification.py content typing and observation classification
    transport.py     HTTP/1.1 client: pooling, cookies, redirects are NOT auto
    extractors.py    static address extraction per content type
    navigation.py    deterministic crawl with two independent depths
    observations.py  provenance ledger for discovered address data
    service.py       facade used by the pipeline stage
"""
from recon_attack_surface_discovery.web_discovery.contracts import (  # noqa: F401
    AssetCandidate,
    FetchRequest,
    FetchResponse,
    Observation,
    Seed,
    WebDiscoveryPolicy,
    WebDiscoveryResult,
)
from recon_attack_surface_discovery.web_discovery.service import WebDiscoveryService  # noqa: F401

__all__ = [
    "AssetCandidate",
    "FetchRequest",
    "FetchResponse",
    "Observation",
    "Seed",
    "WebDiscoveryPolicy",
    "WebDiscoveryResult",
    "WebDiscoveryService",
]

