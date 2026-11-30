"""Web stage component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import urllib.parse
import urllib.request
import urllib.error
from typing import Any, Callable, Dict, List, Optional

from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.infrastructure import run_journal
from recon_attack_surface_discovery.services.scope import TargetScope
from recon_attack_surface_discovery.web_discovery import normalization as web_normalization
from recon_attack_surface_discovery.web_discovery.contracts import Seed, WebDiscoveryPolicy, WebDiscoveryResult
from recon_attack_surface_discovery.shared.errors import GracefulStop
from recon_attack_surface_discovery.shared.models import RunConfig


from typing import Protocol

from recon_attack_surface_discovery.shared.contracts import BlockFactory

class WebStageOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _emit: Callable[..., Any]
    _ensure_target_scope: Callable[..., Any]
    _target_scope: TargetScope
    _web_discovery_policy_for: Callable[..., Any]
    _web_discovery_session: Optional[Any]
    close_web_discovery_session: Callable[..., Any]
    collect_web_discovery_seeds: Callable[..., Any]
    input_service: InputService
    iter_httpx_assets: Callable[..., Any]
    persist_report: Callable[..., Any]
    write_web_observations: Callable[..., Any]


def collect_web_discovery_seeds(
    self: WebStageOperations,
    report: Dict[str, Any],
    target_domain: Optional[str],
    host_filter: Optional[set[str]] = None,
    seed_status_codes: Optional[List[int]] = None,
) -> List[Seed]:
    """Seeds are explicit permissions, never guesses.

    Sources, in priority order:
    1. hosts validated by HTTPX with an admitted final status (the
       standard admission is 2xx/3xx; ``seed_status_codes`` widens it to
       an explicit operator-approved list);
    2. in-scope OSINT URLs harvested by theHarvester.

    Everything else stays out: a textual mention of a host is not a
    permission to connect. ``host_filter`` restricts seeds to a specific
    set of hosts (the controlled supplement after Active DNS Discovery).
    """
    target = (target_domain or "").strip().lower()
    admitted_statuses: Optional[set[int]] = None if seed_status_codes is None else {int(code) for code in seed_status_codes}
    seeds: List[Seed] = []
    seen: set[str] = set()

    def add(raw_url: str, source_type: str) -> None:
        url = str(raw_url).strip()
        if not url:
            return
        host = web_normalization.url_host(url)
        if not host:
            return
        if target and host != target and not host.endswith("." + target):
            return
        if host_filter is not None and host not in host_filter:
            return
        canonical = web_normalization.canonical_url(url)
        if canonical is None:
            return
        key = web_normalization.dedup_key(canonical) or canonical
        if key in seen:
            return
        seen.add(key)
        seeds.append(Seed(url=canonical, host=host, source_type=source_type))

    for asset in self.iter_httpx_assets(report):
        for record in asset.get("result-httpx", []) or []:
            if not isinstance(record, dict):
                continue
            status = record.get("status-code")
            if isinstance(status, str) and status.strip().isdigit():
                # Tolerate digit-string statuses exactly like the graph
                # layer does; producers occasionally emit "200".
                status = int(status.strip())
            if not isinstance(status, int):
                continue
            if admitted_statuses is None:
                if not 200 <= status <= 399:
                    continue
            elif status not in admitted_statuses:
                continue
            url = record.get("url")
            if isinstance(url, str) and url.strip():
                add(url, "validated-httpx")

    for item in report.get("theharvester-url-observations", []) or []:
        if not isinstance(item, dict):
            continue
        if item.get("scope-status") != "in-scope":
            continue
        value = str(item.get("value", "")).strip()
        if value:
            add(value, "osint")

    return seeds


def run_web_discovery_stage(
    self: WebStageOperations,
    report: Dict[str, Any],
    target_domain: Optional[str],
    run_config: RunConfig,
    output_path: Any,
    *, LiveBlock: BlockFactory, WebDiscoveryService: Any
) -> Optional[WebDiscoveryResult]:
    """Stage 2: web asset discovery over validated seeds.

    The stage session (scope, transport, cookies, ledger, budget) is
    kept on the instance so the Active DNS Discovery stage can run a
    bounded supplement pass within the remaining budget."""
    summary = report.setdefault("summary", {})
    summary["web-discovery"] = {
        "enabled": run_config.web_discovery,
        "page-depth": run_config.web_page_depth_display,
        "artifact-depth": run_config.web_artifact_depth_display,
    }
    if not run_config.web_discovery:
        return None

    seeds = self.collect_web_discovery_seeds(report, target_domain, seed_status_codes=run_config.seed_status_codes)
    summary["web-discovery"]["seeds"] = len(seeds)
    stage_block = LiveBlock(
        "PIPELINE 2/6 · WEB ASSET DISCOVERY",
        [
            f"seeds          : {len(seeds)}",
            f"page depth     : {run_config.web_page_depth_display}",
            f"artifact depth : {run_config.web_artifact_depth_display}",
            "transport      : internal http.client (HTTP/1.1, pooled, GET only)",
        ],
    )
    stage_block.open()
    if not seeds:
        summary["web-discovery"]["skipped"] = "no-validated-web-seeds"
        stage_block.close(["status      : skipped", "reason      : no validated web seeds"])
        return None

    # Validated seeds may live on non-standard ports (httpx-confirmed
    # service ports); those endpoints are legitimate discovery targets.
    policy = self._web_discovery_policy_for(run_config, seeds)
    self._ensure_target_scope(target_domain)
    try:
        service = WebDiscoveryService(
            policy=policy,
            resolver=self.input_service.resolve_host_addresses,
            progress=stage_block.update,
            host_membership=self._target_scope.contains_host,
        )
        self._web_discovery_session = service.open(target_domain or "", seeds)
        if run_journal.current() is not None and hasattr(self._web_discovery_session, "transport"):
            self._web_discovery_session.transport.audit = run_journal.web_exchange
        result = self._web_discovery_session.run(seeds)
    except GracefulStop:
        raise
    except Exception as exc:
        partial = getattr(self._web_discovery_session, "last_partial", None)
        if isinstance(partial, WebDiscoveryResult):
            summary["web-discovery"].update(partial.stats)
            self.write_web_observations(report, partial)
            run_journal.web_result(partial)
            if callable(getattr(stage_block, "show_pages", None)):
                stage_block.show_pages(partial.page_summaries)
        self.close_web_discovery_session()
        summary["web-discovery"]["error"] = f"{type(exc).__name__}: {exc}"[:300]
        self._emit("stage-failed", stage="web-discovery", error=type(exc).__name__)
        self.persist_report(report, output_path, enforce_limits=False)
        stage_block.close(["status      : failed", f"error       : {type(exc).__name__}"])
        return None

    stats = dict(result.stats)
    stats["enabled"] = True
    stats["seeds"] = len(seeds)
    stats["page-depth"] = run_config.web_page_depth_display
    stats["artifact-depth"] = run_config.web_artifact_depth_display
    if result.coverage_limits:
        stats["coverage-limits"] = list(result.coverage_limits)
    summary["web-discovery"] = stats

    self.write_web_observations(report, result)
    run_journal.web_result(result)
    self.persist_report(report, output_path, enforce_limits=False)

    close_lines = [
        f"Pages processed     : {result.stats.get('pages-processed', 0)}",
        f"Artifacts inspected : {result.stats.get('artifacts-inspected', 0)}",
        f"Address observations: {result.stats.get('address-observations', 0)}",
        f"New asset candidates: {result.stats.get('new-asset-candidates', 0)}",
        f"Relevant URLs       : {result.stats.get('relevant-urls', 0)}",
        f"Duplicates          : {result.stats.get('duplicates', 0)}",
        f"Outside scope       : {result.stats.get('outside-scope', 0)}",
    ]
    self._emit(
        "web-stats",
        pages=result.stats.get("pages-processed", 0),
        artifacts=result.stats.get("artifacts-inspected", 0),
        observations=result.stats.get("address-observations", 0),
    )
    if result.coverage_limits:
        close_lines.append("Coverage            : Limited")
        for limit in result.coverage_limits[:5]:
            close_lines.append(f"  - {limit}")
        self._emit("coverage-limited", limits=list(result.coverage_limits[:5]))
    else:
        close_lines.append("Coverage            : Complete")
    if callable(getattr(stage_block, "show_pages", None)):
        stage_block.show_pages(result.page_summaries)
    stage_block.close(close_lines)
    return result


def _ensure_target_scope(self: WebStageOperations, target_domain: Optional[str]) -> TargetScope:
    """The run's scope authority, materialized per target when a stage
    is invoked directly (the pipeline builds it once in run_pipeline;
    direct stage calls must not inherit a stale/empty authority)."""
    normalized = str(target_domain or "").strip().lower().rstrip(".")
    if normalized and normalized != self._target_scope.target_domain:
        self._target_scope = TargetScope(normalized)
    return self._target_scope


def _web_discovery_policy_for(run_config: RunConfig, seeds: List[Seed]) -> WebDiscoveryPolicy:
    """Standard policy for one web-discovery pass. Validated seeds may
    live on non-standard ports (httpx-confirmed service ports); those
    endpoints are legitimate discovery targets and extend the scheme's
    allowed ports."""
    allowed_ports: Dict[str, List[int]] = {"http": [80], "https": [443]}
    for seed in seeds:
        parsed = urllib.parse.urlsplit(seed.url)
        if parsed.port:
            bucket = allowed_ports.setdefault(parsed.scheme, [80 if parsed.scheme == "http" else 443])
            if parsed.port not in bucket:
                bucket.append(parsed.port)
    return WebDiscoveryPolicy(
        page_depth=run_config.web_page_depth,
        artifact_depth=run_config.web_artifact_depth,
        allowed_ports=allowed_ports,
    )


def run_web_discovery_supplement_stage(
    self: WebStageOperations,
    report: Dict[str, Any],
    target_domain: Optional[str],
    run_config: RunConfig,
    output_path: Any,
    seeds: List[Seed],
    *, LiveBlock: BlockFactory, WebDiscoveryService: Any
) -> Optional[WebDiscoveryResult]:
    """Controlled additional web-discovery pass over new permitted entry
    points (Active DNS Discovery output). Reuses the stage-2 session:
    budget, ledger, scope and cookie jars continue — the pass runs
    strictly within the remaining budget. When stage 2 never opened a
    session (it was skipped for lack of validated seeds), a one-off
    session is opened here so the supplement pass after Active DNS
    Discovery is not silently lost (fix)."""
    if not run_config.web_discovery or not seeds:
        return None
    summary = report.setdefault("summary", {})
    session = self._web_discovery_session
    lazy_session = False
    if session is None:
        self._ensure_target_scope(target_domain)
        service = WebDiscoveryService(
            policy=self._web_discovery_policy_for(run_config, seeds),
            resolver=self.input_service.resolve_host_addresses,
            host_membership=self._target_scope.contains_host,
        )
        session = service.open(target_domain or "", seeds)
        self._web_discovery_session = session
        lazy_session = True
        summary.setdefault("web-discovery", {})["supplement-session"] = "opened-on-demand"
    stage_block = LiveBlock(
        "PIPELINE 3/6 · WEB DISCOVERY / supplement (new entry points)",
        [
            f"seeds          : {len(seeds)}",
            f"budget-left    : {session.policy.max_requests - session.budget.requests_total} requests",
            "transport      : session reused (cookies + ledger + budget)"
            if not lazy_session else
            "transport      : one-off session (stage 2 had no seeds)",
        ],
    )
    stage_block.open()
    try:
        if run_journal.current() is not None and hasattr(session, "transport"):
            session.transport.audit = run_journal.web_exchange
        result = session.run(seeds, progress=stage_block.update)
    except GracefulStop:
        raise
    except Exception as exc:
        partial = getattr(session, "last_partial", None)
        if isinstance(partial, WebDiscoveryResult):
            self.write_web_observations(report, partial)
            run_journal.web_result(partial)
            summary.setdefault("web-discovery", {})["supplement"] = partial.stats
        if lazy_session:
            self.close_web_discovery_session()
        summary.setdefault("web-discovery", {})["supplement-error"] = f"{type(exc).__name__}: {exc}"[:300]
        self._emit("stage-failed", stage="active-dns", error=type(exc).__name__)
        self.persist_report(report, output_path, enforce_limits=False)
        stage_block.close(["status      : failed", f"error       : {type(exc).__name__}"])
        return None
    stats = dict(result.stats)
    stats["seeds"] = len(seeds)
    summary.setdefault("web-discovery", {})["supplement"] = stats
    self.write_web_observations(report, result)
    run_journal.web_result(result)
    self.persist_report(report, output_path, enforce_limits=False)
    if callable(getattr(stage_block, "show_pages", None)):
        stage_block.show_pages(result.page_summaries)
    stage_block.close([
        f"Pages processed     : {result.stats.get('pages-processed', 0)}",
        f"Artifacts inspected : {result.stats.get('artifacts-inspected', 0)}",
        f"New asset candidates: {result.stats.get('new-asset-candidates', 0)}",
    ])
    return result


def close_web_discovery_session(self: WebStageOperations) -> None:
    session = getattr(self, "_web_discovery_session", None)
    if session is not None:
        session.close()
        self._web_discovery_session = None


