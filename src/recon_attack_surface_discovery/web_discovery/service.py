"""WebDiscoveryService: the facade used by the pipeline stage.

Assembles policy + scope + transport + ledger + budget, executes the
navigation engine over permitted seeds and converts everything into the
contracted result: host candidates (for standard DNS validation), observed
IPs (from real connections), a compact observation catalog with provenance,
statistics, errors and coverage limitations.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set

from recon_attack_surface_discovery.web_discovery import classification, normalization
from recon_attack_surface_discovery.web_discovery.budget import Budget
from recon_attack_surface_discovery.web_discovery.contracts import (
    Seed,
    WebDiscoveryPolicy,
    WebDiscoveryResult,
)
from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine
from recon_attack_surface_discovery.web_discovery.observations import ObservationLedger
from recon_attack_surface_discovery.web_discovery.presentation import summarize_pages
from recon_attack_surface_discovery.web_discovery.scope import ScopeGuard
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport

# Kinds that carry infrastructure relevance for the compact catalog.
CATALOG_KINDS = {
    classification.KIND_DOMAIN,
    classification.KIND_SUBDOMAIN,
    classification.KIND_IP,
    classification.KIND_NAVIGATION_URL,
    classification.KIND_API_REFERENCE,
    classification.KIND_CONFIGURATION,
    classification.KIND_SOURCE_MAP,
    classification.KIND_SCRIPT,
    classification.KIND_WEBSOCKET,
    classification.KIND_EXTERNAL,
}


class WebDiscoverySession:
    """Reusable resources of one discovery stage: scope, transport, ledger
    and budget live across passes. A second pass (e.g. after Active DNS
    Discovery produces new entry points) therefore continues within the
    remaining budget, keeps the accumulated observation ledger and reuses
    the per-origin cookie jars of the same client. Engines are cheap
    per-pass state (queue, fetch dedup) and are created per run."""

    def __init__(self, service: "WebDiscoveryService", target_domain: str, seed_hosts: Set[str]):
        self.service = service
        self.policy = service.policy
        self.target_domain = target_domain
        self.scope = ScopeGuard(
            target_domain,
            resolver=service.resolver,
            allowed_ports=self.policy.allowed_ports,
            dns_cache_ttl=self.policy.dns_cache_ttl,
            host_membership=service.host_membership,
        )
        self.transport = HttpTransport(self.policy)
        self.ledger = ObservationLedger(self.policy.max_records)
        self.budget = Budget(self.policy)
        self.seed_hosts = {normalization.normalize_host(host) for host in seed_hosts}
        self.observed_ips: Dict[str, Any] = {}
        self.stats_total: Dict[str, Any] = {}
        self.closed = False
        self.last_partial: Optional[WebDiscoveryResult] = None

    def run(self, seeds: List[Seed], progress: Optional[Callable[[str], None]] = None) -> WebDiscoveryResult:
        if self.closed:
            raise RuntimeError("web discovery session is closed")
        engine = NavigationEngine(
            policy=self.policy,
            scope=self.scope,
            transport=self.transport,
            ledger=self.ledger,
            budget=self.budget,
            seed_hosts=self.seed_hosts,
            progress=progress if progress is not None else self.service.progress,
        )
        self.last_partial = None
        try:
            engine.run(seeds)
        except Exception as exc:
            # Keep diagnostic evidence even when an unexpected stage error
            # aborts the pass. Never promote partial candidates automatically.
            self.last_partial = self.service._collect_result(engine, self.ledger, self.budget)
            self.last_partial.candidates = []
            self.last_partial.errors.append(type(exc).__name__)
            self.last_partial.coverage_limits.append("web pass interrupted by " + type(exc).__name__)
            raise
        finally:
            self.transport.close_pool()
        for key, value in engine.stats.items():
            if isinstance(value, (int, float)):
                self.stats_total[key] = self.stats_total.get(key, 0) + value
        for address, observation in engine.observed_ips.items():
            self.observed_ips.setdefault(address, observation)
        result = self.service._collect_result(engine, self.ledger, self.budget)
        # Multi-pass sessions report cumulative engine statistics: the
        # supplement pass continues the first pass, so its result carries
        # combined numbers (observed_ips below is cumulative for the same
        # reason; ledger and budget are shared objects and already
        # cumulative).
        for key, value in self.stats_total.items():
            result.stats[key] = value
        # The result carries the cumulative connection-IP record so a
        # second pass never drops the first pass's observed peers.
        result.observed_ips = list(self.observed_ips.values())
        return result

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.transport.close()


class WebDiscoveryService:
    def __init__(
        self,
        policy: Optional[WebDiscoveryPolicy] = None,
        resolver: Optional[Callable[[str], List[str]]] = None,
        progress: Optional[Callable[[str], None]] = None,
        host_membership: Optional[Callable[[str], bool]] = None,
    ):
        self.policy = policy or WebDiscoveryPolicy()
        self.resolver = resolver
        self.progress = progress
        # External membership authority (the pipeline's central TargetScope):
        # one scope decision shared across every network component.
        self.host_membership = host_membership

    def run(self, target_domain: str, seeds: List[Seed]) -> WebDiscoveryResult:
        """Execute one discovery run over explicitly permitted seeds."""
        session = self.open(target_domain, seeds)
        try:
            return session.run(seeds)
        finally:
            session.close()

    def open(self, target_domain: str, seeds: List[Seed]) -> WebDiscoverySession:
        """Open a reusable session for one stage (single or multi pass)."""
        seed_hosts: Set[str] = set()
        for seed in seeds:
            host = normalization.url_host(seed.url)
            if host:
                seed_hosts.add(host)
        return WebDiscoverySession(self, target_domain, seed_hosts)

    # ------------------------------------------------------------- assembly

    def _collect_result(self, engine: NavigationEngine, ledger: ObservationLedger, budget: Budget) -> WebDiscoveryResult:
        candidates = list(engine.candidates.values())
        serialized = self._serialize_catalog(ledger)

        stats = self._build_stats(engine, ledger, budget, serialized)
        errors = self._collect_errors(engine)
        coverage = self._collect_coverage(engine, ledger)

        return WebDiscoveryResult(
            candidates=candidates,
            observations=list(ledger.observations),
            observed_ips=list(engine.observed_ips.values()),
            stats=stats,
            errors=errors,
            coverage_limits=coverage,
            serialized_observations=serialized,
            page_summaries=summarize_pages(engine.display_traces, self.policy.page_depth),
        )

    def _serialize_catalog(self, ledger: ObservationLedger) -> Dict[str, Any]:
        """Compact, bounded catalog: only infrastructure-relevant records."""
        full = ledger.serialize()
        relevant: List[Dict[str, Any]] = []
        excluded_counter: Dict[str, int] = dict(full.get("excluded", {}))
        dropped_static = 0
        dropped_unknown = 0
        for item in ledger.observations:
            if item.kind not in CATALOG_KINDS:
                # Unknown-kind records (e.g. html-fallback observations)
                # are not static resources; conflating the two corrupted
                # the exclusion statistics.
                if item.kind == classification.KIND_UNKNOWN:
                    dropped_unknown += 1
                else:
                    dropped_static += 1
                continue
            relevant.append(item.as_dict())
        if dropped_static:
            excluded_counter["ordinary-static-resource"] = (
                excluded_counter.get("ordinary-static-resource", 0) + dropped_static
            )
        if dropped_unknown:
            excluded_counter["unknown-resource"] = (
                excluded_counter.get("unknown-resource", 0) + dropped_unknown
            )
        return {
            "observations": relevant,
            "total-unique": len(relevant),
            "truncated": bool(full.get("truncated")),
            "excluded": dict(sorted(excluded_counter.items())),
            "duplicates": full.get("duplicates", 0),
        }

    def _build_stats(
        self,
        engine: NavigationEngine,
        ledger: ObservationLedger,
        budget: Budget,
        serialized: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Console/report statistics (report §15)."""
        observations = serialized.get("observations", [])
        address_observations = sum(
            1 for item in observations if item.get("kind") in (
                classification.KIND_DOMAIN,
                classification.KIND_SUBDOMAIN,
                classification.KIND_IP,
            )
        )
        return {
            "pages-processed": engine.stats.get("pages-processed", 0),
            "artifacts-inspected": engine.stats.get("artifacts-inspected", 0),
            "address-observations": address_observations,
            "new-asset-candidates": len(engine.candidates),
            "relevant-urls": ledger.relevant_url_count(),
            "duplicates": serialized.get("duplicates", 0) + engine.stats.get("duplicates", 0),
            "outside-scope": serialized.get("excluded", {}).get("outside-scope", 0)
            + serialized.get("excluded", {}).get("link-external", 0),
            "requests": engine.stats.get("requests", 0),
            "transport-errors": engine.stats.get("transport-errors", 0),
            "observed-ips": len(engine.observed_ips),
            "budget": budget.snapshot(),
            "budget-limits-hit": list(budget.exhausted),
        }

    def _collect_errors(self, engine: NavigationEngine) -> List[str]:
        errors: List[str] = []
        if engine.stats.get("transport-errors", 0):
            errors.append(
                f"{engine.stats['transport-errors']} request(s) failed at the transport level"
            )
        return errors

    def _collect_coverage(self, engine: NavigationEngine, ledger: ObservationLedger) -> List[str]:
        """Honest coverage limitations (never silent success)."""
        coverage: List[str] = []
        if engine.stats.get("transport-errors"):
            coverage.append(f"{engine.stats['transport-errors']} request(s) failed at the transport level")
        if engine.budget.exhausted:
            coverage.append("request or data budget limited coverage")
        excluded = ledger.serialize().get("excluded", {})
        if excluded.get("page-depth-limit"):
            coverage.append(
                f"page depth limit reached: {excluded['page-depth-limit']} link(s) recorded without fetching"
            )
        if excluded.get("artifact-depth-limit"):
            coverage.append(
                f"artifact depth limit reached: {excluded['artifact-depth-limit']} reference(s) recorded without fetching"
            )
        if excluded.get("max-size"):
            coverage.append(f"{excluded['max-size']} response(s) truncated at the size limit")
        if excluded.get("robots-disallowed"):
            coverage.append(f"{excluded['robots-disallowed']} path(s) skipped per robots.txt")
        if excluded.get("scope-external") or excluded.get("outside-scope"):
            coverage.append("external references recorded as observations only")
        if excluded.get("host-dns-not-resolved"):
            coverage.append(f"{excluded['host-dns-not-resolved']} host(s) not resolvable, not fetched")
        if excluded.get("host-restricted-address"):
            coverage.append(f"{excluded['host-restricted-address']} host(s) resolve to restricted addresses, not fetched")
        if excluded.get("incomplete-response"):
            coverage.append(f"{excluded['incomplete-response']} response(s) incomplete; treated as partial")
        return coverage
