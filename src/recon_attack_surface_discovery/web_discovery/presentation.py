"""Read-only summaries of actual navigation results for the CLI.

No scheduling, parsing or ledger decisions are made here. Counts are unique
new ledger observations (in-scope host/URL references and unverified content IPs), attributed to the first fetched page via
its source chain. Ordinary resource URLs and fetch-status records are not
reported as address discoveries.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from recon_attack_surface_discovery.web_discovery.contracts import Observation


@dataclass(frozen=True)
class ResourceTrace:
    requested_url: str
    url: str
    source_url: Optional[str]
    is_page: bool
    depth: int
    status: Optional[int]
    complete: bool
    artifacts: int
    observations: tuple[Observation, ...]
    queued_urls: tuple[str, ...] = ()


@dataclass(frozen=True)
class PageSummary:
    requested_url: str
    url: str
    depth: int
    max_depth: str
    status: Optional[int]
    complete: bool
    artifacts: int
    counts: dict[str, int] = field(default_factory=dict)
    artifact_counts: dict[str, int] = field(default_factory=dict)


def observation_bucket(kind: str) -> Optional[str]:
    if kind in ('domain', 'subdomain'):
        return kind
    if kind == 'ip-address':
        return 'ip'
    if kind in ('navigation-url', 'api-reference', 'websocket-reference'):
        return 'url'
    return None


def is_address_observation(obs: Observation) -> bool:
    # Content IPs intentionally stay unverified diagnostic observations;
    # counting them is not an authorization or a claim of ownership.
    if obs.kind == "ip-address":
        return obs.classification_reason == "ip-in-content"
    if obs.scope_status != 'in-scope' or not observation_bucket(obs.kind):
        return False
    # Navigation status, redirect and fetch records describe operations,
    # not newly found references. Use the existing classification only.
    if obs.kind in ('navigation-url', 'api-reference', 'websocket-reference'):
        return obs.validation_status in ('observed', 'not-fetched', 'declared-not-submitted', 'observed-not-connected', 'observed-not-fetched') and obs.classification_reason not in ('redirect-chain', 'ip-port-declaration')
    return True


def summarize_pages(traces: list[ResourceTrace], page_depth: Optional[int]) -> list[PageSummary]:
    # A retried navigation is one page, using its last actual response.
    # For shared resources, retain the first processing path.
    page_by_request = {t.requested_url: i for i, t in enumerate(traces) if t.is_page}
    by_url: dict[str, int] = {}
    for i, trace in enumerate(traces):
        owner = page_by_request[trace.requested_url] if trace.is_page else i
        for url in (trace.requested_url, trace.url):
            by_url.setdefault(url, owner)
    pages = list(page_by_request.values())
    totals = {i: set() for i in pages}
    artifact_totals = {i: set() for i in pages}
    artifacts = {i: 0 for i in pages}
    for i, trace in enumerate(traces):
        owner = page_by_request[trace.requested_url] if trace.is_page else i
        visited = set()
        while not traces[owner].is_page:
            if owner in visited:
                break
            visited.add(owner)
            parent = by_url.get(traces[owner].source_url or '')
            if parent is None:
                break
            owner = parent
        if owner not in totals:
            continue
        artifacts[owner] += trace.artifacts
        # The existing queue may contain navigation links that do not have
        # ledger records until they are visited. Count these as references,
        # not as confirmed responses; do not enqueue anything here.
        for url in trace.queued_urls:
            entry = ('url', url)
            totals[owner].add(entry)
            if not trace.is_page:
                artifact_totals[owner].add(entry)
        for obs in trace.observations:
            if not is_address_observation(obs):
                continue
            entry = (observation_bucket(obs.kind), obs.value)
            totals[owner].add(entry)
            if not trace.is_page:
                artifact_totals[owner].add(entry)
    def count(entries):
        return {k: sum(1 for kind, _ in entries if kind == k) for k in ('ip', 'domain', 'subdomain', 'url')}
    return [PageSummary(traces[i].requested_url, traces[i].url, traces[i].depth,
                        'unlimited' if page_depth is None else str(page_depth), traces[i].status,
                        traces[i].complete, artifacts[i], count(totals[i]), count(artifact_totals[i])) for i in pages]
