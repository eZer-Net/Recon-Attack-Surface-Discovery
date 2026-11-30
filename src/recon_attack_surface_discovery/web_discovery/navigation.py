"""Deterministic navigation with two independent depths.

Page Navigation Depth counts transitions between HTML pages. Artifact
Depth counts dependency hops of a page (JS -> its map -> embedded sources).
Fetching JavaScript never advances page depth; navigating to a page never
advances artifact depth (it resets to the page's own artifacts). The queue
is two-level and FIFO inside each level: HTML pages drain before artifact
dependencies, so a burst of scripts can no longer eat the request budget
before the site's pages are even visited. Identity is the normalized fetch
key, so a resource found several ways is fetched once, the first
provenance is preserved in the observation and every further occurrence is
counted under 'duplicates'.
"""
from __future__ import annotations

import hashlib
import re
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from recon_attack_surface_discovery.web_discovery import classification, extractors, normalization
from recon_attack_surface_discovery.web_discovery.budget import Budget
from recon_attack_surface_discovery.web_discovery.contracts import (
    AssetCandidate,
    FetchRequest,
    FetchResponse,
    Observation,
    Seed,
    WebDiscoveryPolicy,
)
from recon_attack_surface_discovery.web_discovery.observations import ObservationLedger
from recon_attack_surface_discovery.web_discovery.scope import HostCheck, ScopeGuard
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport

from recon_attack_surface_discovery.web_discovery.presentation import ResourceTrace

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass
class QueueItem:
    url: str
    is_page: bool
    page_depth: int
    artifact_depth: int
    source_url: Optional[str]
    source_type: str
    discovery_method: str
    referer: Optional[str] = None
    resource_kind: str = classification.ResourceKind.UNKNOWN
    is_seed: bool = False


@dataclass
class _OriginState:
    robots: Optional[extractors.RobotsRules] = None
    robots_fetched: bool = False
    sitemaps_fetched: Set[str] = field(default_factory=set)
    rate_limited_hits: int = 0
    blocked: bool = False
    content_signatures: Set[str] = field(default_factory=set)


class NavigationEngine:
    """Executes one discovery run. All state lives here; the service only
    assembles inputs and reads the result."""

    def __init__(
        self,
        policy: WebDiscoveryPolicy,
        scope: ScopeGuard,
        transport: HttpTransport,
        ledger: ObservationLedger,
        budget: Budget,
        seed_hosts: Set[str],
        progress: Optional[Callable[[str], None]] = None,
    ):
        self.policy = policy
        self.scope = scope
        self.transport = transport
        self.ledger = ledger
        self.budget = budget
        self.seed_hosts = {normalization.normalize_host(host) for host in seed_hosts}
        self.progress = progress
        self.queue: deque = deque()
        self.queued: Dict[str, QueueItem] = {}
        self.fetched: Set[str] = set()
        self.candidates: Dict[str, AssetCandidate] = {}
        self.candidates_overflow = 0
        self.observed_ips: Dict[str, Observation] = {}
        self.origins: Dict[str, _OriginState] = {}
        self.stats: Dict[str, Any] = {
            "pages-processed": 0,
            "artifacts-inspected": 0,
            "requests": 0,
            "transport-errors": 0,
            "refusals": 0,
        }
        self._last_request_at = 0.0
        self.display_traces: List[ResourceTrace] = []
        self._display_last_response: Optional[FetchResponse] = None

    # ---------------------------------------------------------------- queue

    def enqueue(self, item: QueueItem) -> None:
        key = normalization.dedup_key(item.url)
        if key is None:
            self.ledger.record_exclusion("invalid-url")
            return
        existing = self.queued.get(key)
        if existing is not None:
            # Keep the shallowest depth pair; never re-queue for a fetch.
            if self._depth_better(item, existing):
                existing.page_depth = item.page_depth
                existing.artifact_depth = item.artifact_depth
            # The second reference is not lost: it is counted.
            self.ledger.record_exclusion("queue-duplicate-reference")
            return
        if len(self.queued) >= self.policy.max_queue:
            self.ledger.record_exclusion("queue-limit")
            return
        stored = QueueItem(
            url=key,
            is_page=item.is_page,
            page_depth=item.page_depth,
            artifact_depth=item.artifact_depth,
            source_url=item.source_url,
            source_type=item.source_type,
            discovery_method=item.discovery_method,
            referer=item.referer,
            resource_kind=item.resource_kind,
            is_seed=item.is_seed,
        )
        self.queued[key] = stored
        self.queue.append(stored)

    @staticmethod
    def _depth_better(new: QueueItem, existing: QueueItem) -> bool:
        if new.page_depth != existing.page_depth:
            return (new.page_depth is not None and existing.page_depth is not None and new.page_depth < existing.page_depth) or (
                new.page_depth is not None and existing.page_depth is None
            )
        if new.artifact_depth != existing.artifact_depth:
            return (new.artifact_depth is not None and existing.artifact_depth is not None and new.artifact_depth < existing.artifact_depth) or (
                new.artifact_depth is not None and existing.artifact_depth is None
            )
        return False

    # ----------------------------------------------------------------- run

    def run(self, seeds: List[Seed]) -> None:
        for seed in seeds:
            decision = self.scope.classify_url(seed.url)
            if decision.status not in ("allowed",):
                self.ledger.record_exclusion(f"seed-{decision.status}")
                continue
            self.enqueue(QueueItem(
                url=decision.url,
                is_page=True,
                page_depth=0,
                artifact_depth=0,
                source_url=seed.source_url,
                source_type=seed.source_type,
                discovery_method="seed",
                is_seed=True,
            ))

        # Bootstrap robots/sitemap per seed origin before the main loop.
        origins = []
        for item in list(self.queue):
            origin = normalization.url_origin(item.url)
            if origin and origin not in origins:
                origins.append(origin)
        for origin in origins:
            self._bootstrap_origin(origin)

        while self.queue:
            if self.budget.time_exceeded():
                self.ledger.record_exclusion("budget-time")
                break
            if self.budget.bytes_exhausted():
                self.ledger.record_exclusion("budget-bytes")
                break
            item = self._next_queue_item()
            if item is None:
                break
            self._process(item)

    def _next_queue_item(self) -> Optional[QueueItem]:
        """Two-level queue: HTML pages drain before artifact dependencies.

        FIFO order is preserved inside each level; a rate-limited item
        re-queued with ``appendleft`` keeps its front position within its
        own level."""
        for index, entry in enumerate(self.queue):
            if entry.is_page:
                del self.queue[index]
                return entry
        if self.queue:
            return self.queue.popleft()
        return None

    # ---------------------------------------------------------- bootstrap

    def _bootstrap_origin(self, origin: str) -> None:
        state = self._origin_state(origin)
        # Mark the attempt up front: exactly one bootstrap per origin, even
        # when the robots fetch itself fails (no retry storms).
        state.robots_fetched = True
        parsed = urllib.parse.urlsplit(origin)
        robots_url = normalization.canonical_url(f"{parsed.scheme}://{parsed.netloc}/robots.txt")
        if robots_url is None:
            return
        response = self._fetch_url(
            robots_url,
            is_page=False,
            page_depth=0,
            artifact_depth=0,
            source_url=None,
            source_type="web-discovery",
            discovery_method="robots-bootstrap",
            resource_kind=classification.ResourceKind.STATIC,
            referer=None,
            is_seed=True,
        )
        if response is not None and response.status == 200 and response.text:
            rules = extractors.parse_robots(response.text)
            state.robots = rules
            for sitemap_url in rules.sitemaps:
                self._enqueue_sitemap(sitemap_url, origin, depth=0)
        elif response is not None and response.status is not None:
            # No robots: sitemap convention fallback, one attempt per origin.
            state.robots = extractors.RobotsRules()
            sitemap_url = normalization.canonical_url(f"{parsed.scheme}://{parsed.netloc}/sitemap.xml")
            if sitemap_url:
                self._enqueue_sitemap(sitemap_url, origin, depth=0)

    def _enqueue_sitemap(self, url: str, origin: str, depth: int) -> None:
        state = self._origin_state(origin)
        if url in state.sitemaps_fetched or depth > self.policy.sitemap_max_index_depth:
            return
        state.sitemaps_fetched.add(url)
        response = self._fetch_url(
            url,
            is_page=False,
            page_depth=0,
            artifact_depth=0,
            source_url=origin,
            source_type="web-discovery",
            discovery_method="sitemap",
            resource_kind=classification.ResourceKind.XML,
            referer=None,
            is_seed=True,
        )
        if response is None or response.status != 200 or not response.text:
            return
        parsed = extractors.parse_sitemap(response.text)
        for child in parsed.get("sitemaps", []):
            child_decision = self.scope.classify_url(child)
            if child_decision.status == "allowed":
                self._enqueue_sitemap(child_decision.url, origin, depth=depth + 1)
        for page_url in parsed.get("urls", []):
            decision = self.scope.classify_url(page_url)
            if decision.status != "allowed":
                self.ledger.record_exclusion("sitemap-outside-scope")
                continue
            self.enqueue(QueueItem(
                url=decision.url,
                is_page=True,
                page_depth=1,
                artifact_depth=0,
                source_url=url,
                source_type="web-discovery",
                discovery_method="sitemap",
                referer=url,
            ))

    def _origin_state(self, origin: str) -> _OriginState:
        state = self.origins.get(origin)
        if state is None:
            state = _OriginState()
            self.origins[origin] = state
        return state

    # ------------------------------------------------------------ fetching

    def _fetch_url(
        self,
        url: str,
        *,
        is_page: bool,
        page_depth: int,
        artifact_depth: int,
        source_url: Optional[str],
        source_type: str,
        discovery_method: str,
        resource_kind: str,
        referer: Optional[str],
        is_seed: bool,
    ) -> Optional[FetchResponse]:
        """One budgeted, scope-checked, robots-checked fetch with redirect
        chain handling. Returns the final response or None on refusal."""
        host = normalization.url_host(url)
        parsed = urllib.parse.urlsplit(url)
        host_check = self.scope.verify_host(host, trusted=is_seed or host in self.seed_hosts)
        if not host_check.ok:
            self.ledger.record_exclusion(f"host-{host_check.reason}")
            if is_page:
                self._observe(Observation(
                    value=url, kind=classification.KIND_NAVIGATION_URL,
                    source_url=normalization.report_safe_url(source_url), source_type=source_type,
                    discovery_method=discovery_method, page_depth=page_depth, artifact_depth=artifact_depth,
                    scope_status="in-scope", validation_status=host_check.reason,
                    classification_reason="host-not-connectable",
                ))
            return None
        if host_check.restricted_blocked:
            self.ledger.record_exclusion("restricted-addresses-filtered")

        decision = self.scope.classify_url(url)
        if decision.status != "allowed":
            self.ledger.record_exclusion(f"scope-{decision.status}")
            return None

        chain: List[Tuple[str, FetchResponse]] = []
        seen_urls: Set[str] = {url}
        current_url = url
        current_check = host_check
        current_referer = referer
        redirects_left = self.policy.max_redirects
        # Set when the loop breaks before any request went to the wire
        # (origin blocked, robots, budget) — used to separate refusals
        # from transport errors in the stats.
        refused: Optional[str] = None

        while True:
            # Every hop is an independent request: URL, scheme, port, host,
            # connection address and robots state are recomputed from the
            # *current* URL — never carried over from the original address
            # (fix: a redirect once re-sent the request to the original
            # server when the target lived on another allowed port).
            parsed = urllib.parse.urlsplit(current_url)
            scheme = parsed.scheme
            host = normalization.url_host(current_url)
            port = parsed.port or (443 if scheme == "https" else 80)
            connect_host = self._connect_host_for(scheme, current_check, host)
            state = self._origin_state(normalization.url_origin(current_url) or "")
            if not state.robots_fetched:
                # A non-seed origin (redirect target, sitemap entry,
                # cross-origin reference): fetch its robots.txt before the
                # first request to this origin — the robots contract must
                # not depend on how the origin was reached.
                origin = normalization.url_origin(current_url) or ""
                if origin:
                    self._bootstrap_origin(origin)
            if state.blocked:
                self.ledger.record_exclusion("host-rate-limited")
                refused = "host-rate-limited"
                break
            if state.robots is not None and parsed.path:
                if not state.robots.allows(parsed.path):
                    self.ledger.record_exclusion("robots-disallowed")
                    refused = "robots-disallowed"
                    break

            # Per-host accounting always uses the DNS name of the target.
            stop = self.budget.request_allowed(host)
            if stop is not None:
                self.ledger.record_exclusion(stop)
                refused = stop
                break
            self._pace()
            self.budget.charge_request(host)
            self.stats["requests"] += 1
            wire_before = getattr(self.transport, "wire_requests", None)
            # Explicit Host header (http dials the verified IP, so the
            # origin name must travel in a header). Non-default HTTP
            # ports must be part of it: `Host: host:8080` is what the
            # server's virtual-host routing expects.
            host_header = None
            if scheme == "http" and host:
                host_header = host if port == 80 else f"{host}:{port}"
            request = FetchRequest(
                url=current_url,
                purpose="navigation" if is_page else "artifact",
                resource_kind=resource_kind,
                referer=current_referer,
                connect_host=connect_host,
                port=port,
                host_header=host_header,
                is_seed=is_seed,
                expected_addresses=tuple(current_check.addresses),
                # The transport's transparent resend consults the budget
                # before it repeats the request (per-host accounting uses
                # the same DNS name as this loop's charges).
                retry_guard=lambda: self.budget.request_allowed(host),
            )
            response = self.transport.fetch(request)
            self._display_last_response = response
            chain.append((current_url, response))
            self._account_internal_retries(wire_before, host)
            if response.status is not None:
                if not self.budget.charge_bytes(response.decoded_size):
                    # The total-data ceiling was crossed with this
                    # response: no further requests may be spent.
                    self.ledger.record_exclusion("budget-bytes")
                    break
            # Peer accounting never substitutes the pre-connect DNS answer
            # for a real connection (fix: the fallback used to invent an
            # observed connection out of a DNS address), and it does not
            # require a parseable response: a connection that failed
            # mid-read is still a fact about the peer.
            if response.peer_address:
                self._record_observed_ip(
                    response.peer_address,
                    is_page, page_depth, artifact_depth,
                )
                self._verify_peer(current_url, response, current_check)
            if self.progress:
                self.progress(self._progress_line())

            if response.status in REDIRECT_STATUSES and response.redirect_target:
                if redirects_left <= 0:
                    self.ledger.record_exclusion("redirect-limit")
                    self._record_redirect_chain(chain, is_page, page_depth, artifact_depth, source_url, source_type, discovery_method, "redirect-limit")
                    return None
                redirects_left -= 1
                next_decision, next_check, action = self._resolve_redirect(current_url, response.redirect_target, seen_urls)
                if action != "follow":
                    self._observe_redirect_action(next_decision, action, is_page, page_depth, artifact_depth, source_url, source_type, discovery_method)
                    self._record_redirect_chain(chain, is_page, page_depth, artifact_depth, source_url, source_type, discovery_method, f"redirect-{action}")
                    return None
                # The referer of the next hop is the URL that issued the
                # redirect; transport applies the same-origin/cross-origin
                # sanitization.
                current_referer = current_url
                current_url = next_decision
                current_check = next_check
                seen_urls.add(current_url)
                continue
            break

        first_url, final_response = chain[-1] if chain else (url, None)
        if final_response is None:
            if refused is not None:
                # Refused before any request reached the wire — not a
                # transport failure.
                self.stats["refusals"] += 1
            else:
                self.stats["transport-errors"] += 1
            return None
        if len(chain) > 1:
            self._record_redirect_chain(chain, is_page, page_depth, artifact_depth, source_url, source_type, discovery_method, None)
        elif final_response.status in REDIRECT_STATUSES and not final_response.redirect_target:
            # A 3xx without a Location header never enters the multi-hop
            # chain logic; record the single hop so the fetch provenance
            # is not silently lost.
            self._record_redirect_chain(chain, is_page, page_depth, artifact_depth, source_url, source_type, discovery_method, "redirect-no-location")
        if final_response.status != 429:
            # A rate-limited response does not close the fetch identity:
            # the engine re-queues the item once and the retry must not be
            # swallowed by the duplicate-fetch guard.
            self.fetched.add(normalization.dedup_key(url) or url)
        return final_response

    def _account_internal_retries(self, wire_before: Optional[int], host: str) -> None:
        """Charge transparent transport-level retries to the budget.

        A stale pooled socket makes the transport resend the request; that
        internal repeat is a real wire request and is accounted like any
        other (budget, stats, exclusion ledger)."""
        if wire_before is None:
            return
        extra = self.transport.wire_requests - wire_before - 1
        if extra <= 0:
            return
        for _ in range(extra):
            self.budget.charge_request(host)
        self.stats["requests"] += extra
        self.ledger.record_exclusion("transport-retry", extra)

    def _verify_peer(self, url: str, response: FetchResponse, host_check: HostCheck) -> None:
        """Compare the pre-connect DNS decision with the actual peer.

        The transport verifies the peer before sending and pins both
        schemes to a verified address, so a divergence is impossible in
        normal operation; this check stays as defense-in-depth and records
        a divergence should one ever be observed.
        """
        peer = response.peer_address
        if not peer or not host_check.ok:
            return
        if peer in host_check.addresses:
            return
        self._observe(Observation(
            value=peer,
            kind=classification.KIND_IP,
            source_url=normalization.report_safe_url(url) or url,
            source_type="web-discovery",
            discovery_method="http-connection",
            page_depth=None,
            artifact_depth=None,
            scope_status="external",
            validation_status="observed-connection",
            classification_reason="dns-peer-divergence",
        ))

    def _connect_host_for(self, scheme: str, host_check: HostCheck, host: str) -> str:
        """Connection address per scheme.

        Both schemes dial the scope-verified IP:
        - http: pinned address plus an explicit Host header;
        - https: pinned address, while TLS SNI and certificate verification
          keep using the hostname (transport-level pinning). Connecting by
          name would leave a DNS-rebinding race between verification and
          the socket connect; dialing the verified address closes it.
        """
        return host_check.connect_host or host

    def _pace(self) -> None:
        if self.policy.request_pause <= 0:
            return
        now = time.monotonic()
        wait = self.policy.request_pause - (now - self._last_request_at)
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    def _resolve_redirect(
        self, current_url: str, location: str, seen_urls: Set[str]
    ) -> Tuple[str, HostCheck, str]:
        """Classify one redirect hop. Returns (next url, host check, action):
        follow | external | insecure-downgrade | cycle | blocked."""
        current_parts = urllib.parse.urlsplit(current_url)
        target = normalization.canonical_url(location, current_url)
        if target is None:
            return "", HostCheck(False, reason="invalid"), "blocked"
        decision = self.scope.classify_url(target)
        if decision.status == "external":
            return target, HostCheck(False), "external"
        if decision.status != "allowed":
            return target, HostCheck(False), "blocked"
        target_parts = urllib.parse.urlsplit(target)
        target_host = normalization.normalize_host(target_parts.hostname)
        if target_parts.scheme == "http" and current_parts.scheme == "https":
            # An HTTPS navigation must never silently continue over
            # plaintext, regardless of the target host.
            return target, HostCheck(False), "insecure-downgrade"
        if target in seen_urls:
            return target, HostCheck(False), "cycle"
        next_check = self.scope.verify_host(target_host, trusted=target_host in self.seed_hosts)
        if not next_check.ok:
            return target, next_check, "blocked"
        return target, next_check, "follow"

    def _observe_redirect_action(
        self, target: str, action: str, is_page: bool, page_depth: int, artifact_depth: int,
        source_url: Optional[str], source_type: str, discovery_method: str,
    ) -> None:
        reason_map = {
            "external": "external-redirect-target",
            "insecure-downgrade": "https-to-http-downgrade-blocked",
            "cycle": "redirect-cycle-detected",
            "blocked": "redirect-target-blocked",
        }
        self._observe(Observation(
            value=normalization.report_safe_url(target) or target,
            kind=classification.KIND_NAVIGATION_URL if is_page else classification.KIND_EXTERNAL,
            source_url=normalization.report_safe_url(source_url), source_type=source_type,
            discovery_method=discovery_method, page_depth=page_depth, artifact_depth=artifact_depth,
            scope_status="external" if action == "external" else "in-scope",
            validation_status="observed",
            classification_reason=reason_map.get(action, action),
        ))

    def _record_redirect_chain(
        self,
        chain: List[Tuple[str, FetchResponse]],
        is_page: bool,
        page_depth: int,
        artifact_depth: int,
        source_url: Optional[str],
        source_type: str,
        discovery_method: str,
        stop_reason: Optional[str],
    ) -> None:
        """Preserve the whole redirect chain as observations (fix 12)."""
        for index, (hop_url, response) in enumerate(chain):
            if response is None or response.status is None:
                continue
            is_final = index == len(chain) - 1
            self._observe(Observation(
                value=normalization.report_safe_url(hop_url) or hop_url,
                kind=classification.KIND_NAVIGATION_URL if is_page else classification.KIND_SCRIPT,
                source_url=normalization.report_safe_url(source_url), source_type=source_type,
                discovery_method=discovery_method, page_depth=page_depth, artifact_depth=artifact_depth,
                scope_status="in-scope",
                validation_status=f"redirect-hop:{response.status}" if not is_final else f"final:{response.status}",
                classification_reason=stop_reason or "redirect-chain",
            ))

    # ------------------------------------------------------------ processing

    def _process(self, item: QueueItem) -> None:
        before = self.ledger.count()
        artifacts_before = self.stats.get("artifacts-inspected", 0)
        queued_before = len(self.queued)
        self._display_last_response = None
        response = self._process_item(item) or self._display_last_response
        if response is not None:
            self.display_traces.append(ResourceTrace(
                requested_url=normalization.report_safe_url(item.url) or item.url,
                url=normalization.report_safe_url(response.response_url or item.url) or item.url,
                source_url=normalization.report_safe_url(item.source_url),
                is_page=item.is_page, depth=item.page_depth, status=response.status,
                complete=response.complete,
                artifacts=self.stats.get("artifacts-inspected", 0) - artifacts_before,
                observations=tuple(self.ledger.observations[before:]),
                queued_urls=tuple(normalization.report_safe_url(entry.url) or entry.url
                                  for entry in list(self.queued.values())[queued_before:] if entry.is_page),
            ))
        self._display_last_response = None

    def _process_item(self, item: QueueItem) -> Optional[FetchResponse]:
        key = item.url
        if key in self.fetched:
            self.ledger.record_exclusion("duplicate-fetch")
            self.stats["duplicates"] = self.stats.get("duplicates", 0) + 1
            return
        response = self._fetch_url(
            key,
            is_page=item.is_page,
            page_depth=item.page_depth,
            artifact_depth=item.artifact_depth,
            source_url=item.source_url,
            source_type=item.source_type,
            discovery_method=item.discovery_method,
            resource_kind=item.resource_kind if item.resource_kind != classification.ResourceKind.UNKNOWN else (
                classification.ResourceKind.PAGE if item.is_page else classification.ResourceKind.UNKNOWN
            ),
            referer=item.referer,
            is_seed=item.is_seed,
        )
        if response is None:
            return
        if response.status is None:
            self.stats["transport-errors"] += 1
            self._observe_transport_error(item, response)
            return response

        status = response.status
        if status in REDIRECT_STATUSES:
            return response  # redirect without Location was already recorded by chain logic

        if 200 <= status <= 299:
            # Relative references resolve against the *actual* document
            # address (the final redirect hop), never the originally
            # requested URL.
            self._process_success(item, response, document_url=response.response_url or item.url)
            return response

        if status == 429:
            self._handle_rate_limit(item, response)
            return response
        if 400 <= status <= 499:
            reason = {401: "access-restricted", 403: "access-restricted", 404: "missing", 410: "missing"}.get(status, "http-client-error")
            self._record_status_observation(item, response, reason)
            if status in (401, 403, 400, 405, 406, 409):
                # The body may still contain address observations; extract
                # without expanding the queue.
                self._extract_observations_only(item, response)
            return response
        if 500 <= status <= 599:
            self._record_status_observation(item, response, "server-error")
            self._extract_observations_only(item, response)
            return response
        self._record_status_observation(item, response, "unexpected-status")
        return response

    def _handle_rate_limit(self, item: QueueItem, response: FetchResponse) -> None:
        """Honour HTTP 429 per origin, guided by Retry-After.

        The first hit pauses once (bounded by the policy), then the item is
        re-queued. A demanded wait longer than the policy cap never leads
        to an early re-send: the origin is blocked for the pass and the URL
        is recorded as an observation so it is never silently lost.
        """
        origin = normalization.url_origin(item.url) or ""
        state = self._origin_state(origin)
        state.rate_limited_hits += 1
        demanded = self._parse_retry_after(response.header("retry-after"))
        if state.rate_limited_hits == 1 and not state.blocked:
            if demanded is not None and demanded > self.policy.rate_limit_max_wait:
                self._block_rate_limited_origin(item, state, "retry-after-exceeds-policy-limit")
                return
            self._sleep_for_retry_after(demanded)
            self.ledger.record_exclusion("rate-limited-pause")
            self.queue.appendleft(item)
            return
        self._block_rate_limited_origin(item, state, "rate-limited-host-blocked")

    def _block_rate_limited_origin(self, item: QueueItem, state: _OriginState, reason: str) -> None:
        state.blocked = True
        self.ledger.record_exclusion("rate-limited-host-blocked")
        self._observe(Observation(
            value=normalization.report_safe_url(item.url) or item.url,
            kind=classification.KIND_NAVIGATION_URL if item.is_page else classification.KIND_SCRIPT,
            source_url=normalization.report_safe_url(item.source_url), source_type=item.source_type,
            discovery_method=item.discovery_method, page_depth=item.page_depth,
            artifact_depth=item.artifact_depth, scope_status="in-scope",
            validation_status="http-429", classification_reason=reason,
        ))

    def _sleep_for_retry_after(self, demanded: Optional[float]) -> None:
        delay = demanded
        if delay is None:
            delay = min(2.0, self.policy.request_pause * 2)
        time.sleep(max(0.0, min(delay, self.policy.rate_limit_max_wait)))

    @staticmethod
    def _parse_retry_after(raw: Optional[str]) -> Optional[float]:
        """Retry-After: delta-seconds or an HTTP-date; None when unusable."""
        if not raw:
            return None
        value = raw.strip()
        if value.isdigit():
            return float(value)
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())

    def _process_success(self, item: QueueItem, response: FetchResponse, *, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        body = response.body or b""
        kind = classification.decide_resource_kind(
            item.url, response.content_type, body
        )
        complete = response.complete
        if response.stop_reason == "max-size":
            self.ledger.record_exclusion("max-size")
        elif not complete:
            self.ledger.record_exclusion("incomplete-response")

        if kind == classification.ResourceKind.PAGE:
            if not item.is_page:
                # Soft-404: an artifact URL answered with an HTML page
                # (catch-all route, SPA fallback — including a JS/JSON MIME
                # whose body is an HTML document). The fallback body may
                # still carry address data: harvest observations without
                # expanding the queue.
                self._record_status_observation(item, response, "html-fallback-for-artifact", kind=classification.KIND_UNKNOWN)
                self._extract_observations_only(item, response, document_url=base_url)
                return
            self._process_page(item, response, document_url=base_url)
            return

        # Provenance for the artifact fetch itself: every HTTP response that
        # was processed is visible in the report, even when the body yields
        # no address data (report §12: full provenance).
        self._observe(Observation(
            value=normalization.report_safe_url(item.url) or item.url,
            kind=self._artifact_observation_kind(kind),
            source_url=normalization.report_safe_url(item.source_url),
            source_type=item.source_type,
            discovery_method=item.discovery_method,
            page_depth=item.page_depth, artifact_depth=item.artifact_depth,
            scope_status="in-scope", validation_status=f"http-{response.status}"
            + ("" if complete else ";incomplete"),
            classification_reason="artifact-fetched",
        ))

        self.stats["artifacts-inspected"] = self.stats.get("artifacts-inspected", 0) + 1
        text = response.text if response.text is not None else ""
        if kind == classification.ResourceKind.SOURCEMAP:
            self._process_source_map(item, response, text, document_url=base_url)
        elif kind in (classification.ResourceKind.SCRIPT,):
            self._process_javascript(item, response, text, inline=False, document_url=base_url)
        elif kind in (classification.ResourceKind.JSON, classification.ResourceKind.CONFIG):
            self._process_json(item, response, text, document_url=base_url)
        elif kind == classification.ResourceKind.STYLESHEET:
            self._process_css(item, response, text, document_url=base_url)
        else:
            # Unknown text: bounded sniff for JS/JSON payloads.
            self._process_unknown_text(item, response, text, document_url=base_url)

    @staticmethod
    def _artifact_observation_kind(resource_kind: str) -> str:
        mapping = {
            classification.ResourceKind.SOURCEMAP: classification.KIND_SOURCE_MAP,
            classification.ResourceKind.STYLESHEET: classification.KIND_STATIC_RESOURCE,
            classification.ResourceKind.JSON: classification.KIND_CONFIGURATION,
            classification.ResourceKind.CONFIG: classification.KIND_CONFIGURATION,
            classification.ResourceKind.XML: classification.KIND_STATIC_RESOURCE,
        }
        return mapping.get(resource_kind, classification.KIND_SCRIPT)

    def _process_page(self, item: QueueItem, response: FetchResponse, *, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        self.stats["pages-processed"] = self.stats.get("pages-processed", 0) + 1
        text = response.text or ""
        signature = hashlib.sha256(text[:8192].encode("utf-8", errors="ignore")).hexdigest()
        origin = normalization.url_origin(base_url) or ""
        state = self._origin_state(origin)
        if signature in state.content_signatures:
            self._record_status_observation(item, response, "duplicate-content", kind=classification.KIND_NAVIGATION_URL)
            return
        state.content_signatures.add(signature)

        parsed = extractors.extract_html(text, base_url)
        self._record_status_observation(item, response, "page-processed", kind=classification.KIND_NAVIGATION_URL)

        next_page_depth = item.page_depth + 1
        page_depth_ok = self.policy.page_depth is None or next_page_depth <= self.policy.page_depth
        for link in parsed.get("navigation", []):
            url = link["url"]
            decision = self.scope.classify_url(url)
            if decision.status == "external":
                self._observe(Observation(
                    value=normalization.report_safe_url(url) or url,
                    kind=classification.KIND_EXTERNAL,
                    source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                    discovery_method=f"html:{link.get('element', '')}", page_depth=next_page_depth,
                    artifact_depth=item.artifact_depth, scope_status="external",
                    validation_status="observed", classification_reason="external-link",
                ))
                self.ledger.record_exclusion("outside-scope")
                continue
            if decision.status != "allowed":
                self.ledger.record_exclusion(f"link-{decision.status}")
                continue
            if page_depth_ok:
                self.enqueue(QueueItem(
                    url=decision.url, is_page=True, page_depth=next_page_depth,
                    artifact_depth=0, source_url=base_url, source_type="web-discovery",
                    discovery_method=f"html:{link.get('element', '')}", referer=base_url,
                    resource_kind=classification.ResourceKind.PAGE,
                ))
            else:
                self.ledger.record_exclusion("page-depth-limit")
                self._observe(Observation(
                    value=normalization.report_safe_url(decision.url) or decision.url,
                    kind=classification.KIND_NAVIGATION_URL,
                    source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                    discovery_method=f"html:{link.get('element', '')}", page_depth=next_page_depth,
                    artifact_depth=item.artifact_depth, scope_status="in-scope",
                    validation_status="not-fetched", classification_reason="page-depth-limit",
                ))

        artifact_depth_ok = self.policy.artifact_depth is None or 1 <= self.policy.artifact_depth
        for artifact in parsed.get("artifacts", []):
            self._handle_artifact_reference(
                item, artifact["url"], artifact.get("kind", "script"),
                f"html:{artifact.get('element', '')}",
                allowed=artifact_depth_ok and (self.policy.artifact_depth is None or item.artifact_depth + 1 <= self.policy.artifact_depth),
                child_depth=item.artifact_depth + 1,
                document_url=base_url,
            )
        for resource in parsed.get("resources", []):
            self._observe_resource(item, resource["url"], f"html:{resource.get('element', '')}")
        for inline in parsed.get("inline-scripts", []):
            self._process_javascript(item, response, inline, inline=True, document_url=base_url)
        for block in parsed.get("jsonld", []):
            self._process_json(item, response, block, inline=True, document_url=base_url)
        if parsed.get("meta-refresh"):
            self._handle_meta_refresh(item, parsed["meta-refresh"], document_url=base_url)
        for form in parsed.get("forms", []):
            self._observe(Observation(
                value=normalization.report_safe_url(form["action"]) or form["action"],
                kind=classification.KIND_API_REFERENCE,
                source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                discovery_method=f"html:form[{form.get('method', 'get')}]", page_depth=item.page_depth,
                artifact_depth=item.artifact_depth, scope_status="in-scope",
                validation_status="declared-not-submitted", classification_reason="declared-form",
            ))

    def _handle_artifact_reference(
        self, item: QueueItem, url: str, kind_hint: str, method: str, *, allowed: bool, child_depth: int,
        document_url: Optional[str] = None,
    ) -> None:
        base_url = document_url or item.url
        decision = self.scope.classify_url(url)
        if decision.status == "external":
            self._observe(Observation(
                value=normalization.report_safe_url(url) or url,
                kind=classification.KIND_EXTERNAL,
                source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=child_depth,
                scope_status="external", validation_status="observed",
                classification_reason="external-artifact",
            ))
            return
        if decision.status == "websocket":
            self._observe(Observation(
                value=normalization.report_safe_url(url) or url,
                kind=classification.KIND_WEBSOCKET,
                source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=child_depth,
                scope_status="in-scope", validation_status="observed-not-connected",
                classification_reason="websocket-reference",
            ))
            return
        if decision.status != "allowed":
            self.ledger.record_exclusion(f"artifact-{decision.status}")
            return
        resource_kind = {
            "stylesheet": classification.ResourceKind.STYLESHEET,
            "jsonld": classification.ResourceKind.JSON,
            "xml": classification.ResourceKind.XML,
            "sourcemap": classification.ResourceKind.SOURCEMAP,
        }.get(kind_hint, classification.ResourceKind.SCRIPT)
        if not allowed:
            self.ledger.record_exclusion("artifact-depth-limit")
            self._observe(Observation(
                value=normalization.report_safe_url(decision.url) or decision.url,
                kind=classification.KIND_SCRIPT,
                source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=child_depth,
                scope_status="in-scope", validation_status="not-fetched",
                classification_reason="artifact-depth-limit",
            ))
            return
        self.enqueue(QueueItem(
            url=decision.url, is_page=False, page_depth=item.page_depth,
            artifact_depth=child_depth, source_url=base_url, source_type="web-discovery",
            discovery_method=method, referer=base_url, resource_kind=resource_kind,
        ))

    def _handle_meta_refresh(self, item: QueueItem, content: str, *, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        match = re.search(r"url=(\S+)", content, re.IGNORECASE)
        if not match:
            return
        raw = match.group(1).strip("'\";")
        decision = self.scope.classify_url(raw, base_url)
        if decision.status != "allowed":
            self.ledger.record_exclusion(f"meta-refresh-{decision.status}")
            return
        next_page_depth = item.page_depth + 1
        if self.policy.page_depth is not None and next_page_depth > self.policy.page_depth:
            self.ledger.record_exclusion("page-depth-limit")
            return
        self.enqueue(QueueItem(
            url=decision.url, is_page=True, page_depth=next_page_depth, artifact_depth=0,
            source_url=base_url, source_type="web-discovery", discovery_method="meta-refresh",
            referer=base_url, resource_kind=classification.ResourceKind.PAGE,
        ))

    def _process_javascript(self, item: QueueItem, response: FetchResponse, text: str, *, inline: bool, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        method = "inline-script" if inline else "js-content"
        extracted = extractors.extract_javascript(text, base_url)
        source_url = normalization.report_safe_url(base_url)
        for url in extracted.get("urls", [])[: self.policy.references_per_artifact]:
            self._handle_extracted_url(item, url, method, source_url)
        for raw_host in extracted.get("hosts", []):
            self._handle_extracted_host(item, raw_host, method, source_url)
        for ip_entry in extracted.get("ips", [])[: self.policy.references_per_artifact]:
            self._observe_content_ip(ip_entry, method, source_url, item)
        for path in extracted.get("paths", [])[: self.policy.references_per_artifact]:
            self._observe(Observation(
                value=path, kind=classification.KIND_API_REFERENCE,
                source_url=source_url, source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="in-scope", validation_status="declared-not-fetched",
                classification_reason="js-path-declaration",
            ))
        for ws in extracted.get("websocket", []):
            self._observe(Observation(
                value=normalization.report_safe_url(ws) or ws, kind=classification.KIND_WEBSOCKET,
                source_url=source_url, source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="in-scope", validation_status="observed-not-connected",
                classification_reason="websocket-reference",
            ))
        for raw_map in extracted.get("sourcemaps", []):
            decision = self.scope.classify_url(raw_map, base_url)
            if decision.status == "allowed":
                self._handle_artifact_reference(
                    item, decision.url, "sourcemap", f"{method}:sourceMappingURL",
                    allowed=self.policy.artifact_depth is None or item.artifact_depth + 1 <= self.policy.artifact_depth,
                    child_depth=item.artifact_depth + 1,
                    document_url=base_url,
                )
            else:
                self.ledger.record_exclusion(f"sourcemap-{decision.status}")

    def _process_json(self, item: QueueItem, response: FetchResponse, text: str, *, inline: bool = False, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        method = "inline-jsonld" if inline else "json-content"
        self.stats["artifacts-inspected"] = self.stats.get("artifacts-inspected", 0) + 1
        extracted = extractors.extract_json_payload(
            text, base_url, max_depth=self.policy.json_walk_depth, max_nodes=self.policy.json_walk_nodes
        )
        source_url = normalization.report_safe_url(base_url)
        for reason, count in extracted.get("excluded", {}).items():
            self.ledger.record_exclusion(f"json-{reason}", count)
        for url in extracted.get("urls", []):
            self._handle_extracted_url(item, url, method, source_url)
        for raw_host in extracted.get("hosts", []):
            self._handle_extracted_host(item, raw_host, method, source_url)

    def _process_css(self, item: QueueItem, response: FetchResponse, text: str, *, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        extracted = extractors.extract_css(text, base_url)
        for resource in extracted.get("resources", []):
            self._observe_resource(item, resource, "css:url()")
        next_depth = item.artifact_depth + 1
        allowed = self.policy.artifact_depth is None or next_depth <= self.policy.artifact_depth
        for imported in extracted.get("imports", []):
            self._handle_artifact_reference(
                item, imported, "stylesheet", "css:@import",
                allowed=allowed, child_depth=next_depth,
            )

    def _process_source_map(self, item: QueueItem, response: FetchResponse, text: str, *, document_url: Optional[str] = None) -> None:
        base_url = document_url or item.url
        extracted = extractors.extract_source_map(text, base_url)
        source_url = normalization.report_safe_url(base_url)
        if not extracted.get("valid"):
            self._observe(Observation(
                value=normalization.report_safe_url(base_url) or base_url,
                kind=classification.KIND_SOURCE_MAP,
                source_url=source_url, source_type="web-discovery",
                discovery_method="sourcemap", page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="in-scope", validation_status="invalid-payload",
                classification_reason="sourcemap-invalid",
            ))
            return
        for source in extracted.get("sources", []):
            lowered = source.lower()
            if lowered.startswith(("http://", "https://")):
                self._observe(Observation(
                    value=source, kind=classification.KIND_SOURCE_MAP,
                    source_url=source_url, source_type="web-discovery",
                    discovery_method="sourcemap-sources", page_depth=item.page_depth,
                    artifact_depth=item.artifact_depth, scope_status="in-scope",
                    validation_status="observed", classification_reason="sourcemap-external-source",
                ))
                continue
            # Local/webpack paths are recorded as paths; never resolved locally.
            self._observe(Observation(
                value=source, kind=classification.KIND_SOURCE_MAP,
                source_url=source_url, source_type="web-discovery",
                discovery_method="sourcemap-sources", page_depth=item.page_depth,
                artifact_depth=item.artifact_depth, scope_status="in-scope",
                validation_status="observed-local-path", classification_reason="sourcemap-source-path",
            ))
        # Embedded sources are analyzed locally: they consume the artifact
        # budget of this map but never issue HTTP requests.
        for content in extracted.get("contents", []):
            self._process_javascript(item, response, content, inline=False, document_url=base_url)
            self.stats["artifacts-inspected"] = self.stats.get("artifacts-inspected", 0) + 1

    def _process_unknown_text(self, item: QueueItem, response: FetchResponse, text: str, *, document_url: Optional[str] = None) -> None:
        if not text:
            return
        head = text.lstrip()[:64]
        if head.startswith(("{", "[")):
            self._process_json(item, response, text, document_url=document_url)
            return
        self._process_javascript(item, response, text, inline=False, document_url=document_url)

    def _extract_observations_only(self, item: QueueItem, response: FetchResponse, *, document_url: Optional[str] = None) -> None:
        """Harvest address data from error bodies without expanding the queue."""
        base_url = document_url or item.url
        text = response.text if response.text is not None else ""
        if not text or len(text) > self.policy.max_artifact_size:
            return
        kind = classification.decide_resource_kind(item.url, response.content_type, response.body)
        if kind == classification.ResourceKind.PAGE:
            parsed = extractors.extract_html(text, base_url)
            for inline in parsed.get("inline-scripts", []):
                self._process_javascript(item, response, inline, inline=True, document_url=base_url)
            for block in parsed.get("jsonld", []):
                self._process_json(item, response, block, inline=True, document_url=base_url)
        elif kind in (classification.ResourceKind.JSON, classification.ResourceKind.CONFIG):
            self._process_json(item, response, text, document_url=base_url)
        elif kind == classification.ResourceKind.SCRIPT:
            self._process_javascript(item, response, text, inline=False, document_url=base_url)

    # ----------------------------------------------------------- extracted values

    def _handle_extracted_url(self, item: QueueItem, url: str, method: str, source_url: Optional[str]) -> None:
        decision = self.scope.classify_url(url)
        if decision.status == "external":
            self._observe(Observation(
                value=normalization.report_safe_url(url) or url, kind=classification.KIND_EXTERNAL,
                source_url=source_url, source_type="web-discovery", discovery_method=method,
                page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="external", validation_status="observed",
                classification_reason="external-url-reference",
            ))
            return
        if decision.status == "websocket":
            self._observe(Observation(
                value=normalization.report_safe_url(url) or url, kind=classification.KIND_WEBSOCKET,
                source_url=source_url, source_type="web-discovery", discovery_method=method,
                page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="in-scope", validation_status="observed-not-connected",
                classification_reason="websocket-reference",
            ))
            return
        if decision.status == "credentials" or decision.status == "invalid":
            self.ledger.record_exclusion(f"url-{decision.status}")
            return
        host = normalization.url_host(url)
        if host and self.scope.host_in_scope(host):
            self._handle_extracted_host(item, host, method, source_url)
        if decision.status != "allowed":
            self.ledger.record_exclusion(f"url-{decision.status}")
            return
        self._observe(Observation(
            value=normalization.report_safe_url(decision.url) or decision.url,
            kind=classification.KIND_NAVIGATION_URL,
            source_url=source_url, source_type="web-discovery", discovery_method=method,
            page_depth=item.page_depth, artifact_depth=item.artifact_depth,
            scope_status="in-scope", validation_status="observed",
            classification_reason="js-url-reference",
        ))

    def _handle_extracted_host(self, item: QueueItem, raw_host: str, method: str, source_url: Optional[str]) -> None:
        host = normalization.normalize_host(raw_host)
        if not host:
            return
        if self.scope.host_in_scope(host):
            kind = classification.KIND_DOMAIN if host == self.scope.target_domain else classification.KIND_SUBDOMAIN
            self._observe(Observation(
                value=host, kind=kind, source_url=source_url, source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="in-scope", validation_status="candidate-for-dns",
                classification_reason="host-in-configuration",
            ))
            self._add_candidate(host, item, method, source_url)
        else:
            self._observe(Observation(
                value=host, kind=classification.KIND_EXTERNAL,
                source_url=source_url, source_type="web-discovery",
                discovery_method=method, page_depth=item.page_depth, artifact_depth=item.artifact_depth,
                scope_status="external", validation_status="observed",
                classification_reason="external-host-reference",
            ))

    def _observe_content_ip(self, ip_entry: Dict[str, Any], method: str, source_url: Optional[str], item: QueueItem) -> None:
        """Record an IP literal observed inside content.

        An IP mentioned in an artifact is a diagnostic observation of the
        'IP observed in content' category — it never becomes an asset,
        a DNS candidate or an active research target on its own.
        """
        address = str(ip_entry.get("address", "")).strip()
        if not address:
            return
        self._observe(Observation(
            value=address,
            kind=classification.KIND_IP,
            source_url=source_url,
            source_type="web-discovery",
            discovery_method=method,
            page_depth=item.page_depth,
            artifact_depth=item.artifact_depth,
            scope_status="external",
            validation_status="observed-not-verified",
            classification_reason="ip-in-content",
        ))
        url = ip_entry.get("url")
        if url:
            decision = self.scope.classify_url(url)
            self._observe(Observation(
                value=normalization.report_safe_url(url) or url,
                kind=classification.KIND_NAVIGATION_URL,
                source_url=source_url,
                source_type="web-discovery",
                discovery_method=method,
                page_depth=item.page_depth,
                artifact_depth=item.artifact_depth,
                scope_status="external" if decision.status == "external" else "in-scope",
                validation_status="observed-not-fetched",
                classification_reason="ip-port-declaration",
            ))

    def _add_candidate(self, host: str, item: QueueItem, method: str, source_url: Optional[str]) -> None:
        host = normalization.normalize_host(host)
        if not host or host in self.candidates:
            return
        if len(self.candidates) >= self.policy.max_candidates:
            self.candidates_overflow += 1
            return
        kind = "domain" if host == self.scope.target_domain else "subdomain"
        self.candidates[host] = AssetCandidate(
            value=host, kind=kind, source_type="web-discovery",
            source_url=normalization.report_safe_url(source_url),
            discovery_method=method,
            page_depth=item.page_depth, artifact_depth=item.artifact_depth,
        )

    def _observe_resource(self, item: QueueItem, url: str, method: str) -> None:
        host = normalization.url_host(url)
        self._observe(Observation(
            value=normalization.report_safe_url(url) or url,
            kind=classification.KIND_STATIC_RESOURCE,
            source_url=normalization.report_safe_url(item.url), source_type="web-discovery",
            discovery_method=method, page_depth=item.page_depth, artifact_depth=item.artifact_depth,
            scope_status="in-scope" if host and self.scope.host_in_scope(host) else "external",
            validation_status="observed", classification_reason="page-resource-reference",
        ))
        if host and not self.scope.host_in_scope(host):
            self.ledger.record_exclusion("outside-scope")

    def _record_status_observation(self, item: QueueItem, response: FetchResponse, reason: str, *, kind: Optional[str] = None) -> None:
        host = normalization.url_host(item.url)
        validation = f"http-{response.status}"
        if not response.complete:
            validation += ";incomplete"
        self._observe(Observation(
            value=normalization.report_safe_url(item.url) or item.url,
            kind=kind or (classification.KIND_NAVIGATION_URL if item.is_page else classification.KIND_SCRIPT),
            source_url=normalization.report_safe_url(item.source_url), source_type=item.source_type,
            discovery_method=item.discovery_method, page_depth=item.page_depth,
            artifact_depth=item.artifact_depth,
            scope_status="in-scope" if self.scope.host_in_scope(host) else "external",
            validation_status=validation, classification_reason=reason,
        ))

    def _observe_transport_error(self, item: QueueItem, response: FetchResponse) -> None:
        reason_map = {"peer-mismatch": "unsafe-peer-refused"}
        self._observe(Observation(
            value=normalization.report_safe_url(item.url) or item.url,
            kind=classification.KIND_NAVIGATION_URL if item.is_page else classification.KIND_SCRIPT,
            source_url=normalization.report_safe_url(item.source_url), source_type=item.source_type,
            discovery_method=item.discovery_method, page_depth=item.page_depth,
            artifact_depth=item.artifact_depth, scope_status="in-scope",
            validation_status=response.stop_reason or "transport-error",
            classification_reason=reason_map.get(response.stop_reason or "", response.error or "transport-error"),
        ))

    def _record_observed_ip(self, address: str, is_page: bool, page_depth: int, artifact_depth: int) -> None:
        """Remember the IP an HTTP connection actually used (report §12:
        'IP observed during an HTTP connection'). These are observations,
        never automatic DNS-linked assets."""
        if not address or address in self.observed_ips:
            return
        self.observed_ips[address] = Observation(
            value=address,
            kind=classification.KIND_IP,
            source_url=None,
            source_type="web-discovery",
            discovery_method="http-connection",
            page_depth=page_depth if is_page else None,
            artifact_depth=artifact_depth,
            scope_status="in-scope",
            validation_status="observed-connection",
            classification_reason="ip-observed-during-http",
        )

    def _observe(self, observation: Observation) -> None:
        self.ledger.add(observation)

    def _progress_line(self) -> str:
        pages = self.stats.get("pages-processed", 0)
        artifacts = self.stats.get("artifacts-inspected", 0)
        requests = self.stats.get("requests", 0)
        return f"[bar] pages {pages} | artifacts {artifacts} | obs {self.ledger.count()} | req {requests}"
