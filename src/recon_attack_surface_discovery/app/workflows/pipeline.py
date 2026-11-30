"""Pipeline component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

from pathlib import Path
from collections import Counter
from typing import Any, Callable, Dict, List

from recon_attack_surface_discovery.infrastructure.events import EventBus
from recon_attack_surface_discovery.infrastructure import run_journal
from recon_attack_surface_discovery.services.scope import TargetScope
from recon_attack_surface_discovery.shared.models import RunConfig


from typing import Protocol

from recon_attack_surface_discovery.shared.contracts import BlockFactory, BlockWriter

class PipelineOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _emit: Callable[..., Any]
    _target_scope: TargetScope
    apply_cdncheck_single_result: Callable[..., Any]
    apply_http_status_filter: Callable[..., Any]
    apply_httpx_single_result: Callable[..., Any]
    apply_ports_single_result: Callable[..., Any]
    apply_theharvester_summary: Callable[..., Any]
    build_ip_group_map: Callable[..., Any]
    close_web_discovery_session: Callable[..., Any]
    collect_resolved_http_targets: Callable[..., Any]
    events: EventBus
    execute_parallel_stage: Callable[..., Any]
    format_command: Callable[..., Any]
    get_httpx_submit_delay: Callable[..., Any]
    initialize_port_scan_notes: Callable[..., Any]
    merge_discovered_assets: Callable[..., Any]
    persist_report: Callable[..., Any]
    port_scan_skip_reason: Callable[..., Any]
    run_active_dns_discovery_stage: Callable[..., Any]
    run_cdncheck_single: Callable[..., Any]
    run_certificate_transparency_stage: Callable[..., Any]
    run_httpx_single: Callable[..., Any]
    run_nmap_single: Callable[..., Any]
    run_standardization_stage: Callable[..., Any]
    run_theharvester_stage: Callable[..., Any]
    run_web_candidate_standardization_stage: Callable[..., Any]
    run_web_discovery_stage: Callable[..., Any]
    update_runtime_summary: Callable[..., Any]


def run_pipeline(
    self: PipelineOperations,
    target_domain: str,
    tool_paths: Dict[str, str],
    run_config: RunConfig,
    output_path: Any,
    raw_harvester_base_path: Path,
    theharvester_api_sources: List[str],
    *, LiveBlock: BlockFactory, get_cdncheck_workers: Any, get_httpx_workers: Any, get_ports_workers: Any, print_block: BlockWriter, view: Any = None
) -> Dict[str, Any]:
    # One scope authority for this run: shared by every admission
    # decision and by the web-discovery ScopeGuard (injected below).
    self._report = None
    self._target_scope = TargetScope(target_domain)
    if view is not None:
        view.begin(1, "PASSIVE DISCOVERY", "theHarvester · Certificate Transparency")
    self._emit("stage-started", stage="passive-discovery", target=target_domain)
    raw_harvester_json, raw_harvester_json_path, harvester_assets, harvester_returncode = self.run_theharvester_stage(
        target_domain=target_domain,
        theharvester_path=tool_paths["theharvester"],
        raw_output_base_path=raw_harvester_base_path,
    )

    # --------------------------------------------------------------
    # Stage 1/6 · Passive Discovery: theHarvester + Certificate
    # Transparency. Their permitted results are the input of stage 2.
    discovery_sources: Dict[str, List[Dict[str, Any]]] = {"theHarvester": harvester_assets}
    discovery_sources["certificate-transparency"] = self.run_certificate_transparency_stage(target_domain)
    raw_assets = self.merge_discovered_assets(discovery_sources, target_domain)
    self._emit(
        "stage-completed", stage="passive-discovery",
        sources={name: len(items) for name, items in discovery_sources.items()},
    )

    run_journal.artifact("01-passive", {"sources": discovery_sources, "candidates": raw_assets})
    if view is not None:
        passive_counts = Counter(item.get("type") for item in raw_assets)
        view.finish([f"theHarvester : {len(harvester_assets)} candidates",
                     f"Certificate Transparency : {len(discovery_sources['certificate-transparency'])} candidates",
                     f"Unique candidates : {len(raw_assets)}",
                     f"Candidates by type : IP: {passive_counts['ip']} | Domain: {passive_counts['domain']} | Subdomain: {passive_counts['subdomain']} | URL: {passive_counts['url']}"])
        view.begin(2, "WEB DISCOVERY", f"Page depth: {run_config.web_page_depth_display} | Artifact depth: {run_config.web_artifact_depth_display}")

    # --------------------------------------------------------------
    # Stage 2/6 · Web Discovery. Preliminary DNS and HTTP checks are
    # allowed here to obtain web entry points; the final infrastructure
    # graph is formed later, after every discovery source has run.
    self._emit("stage-started", stage="standardization", assets=len(raw_assets))
    report, _, _, _ = self.run_standardization_stage(raw_assets, run_config, output_path, target_domain)
    # Alive from here on: a Ctrl+C after this point can still persist the
    # partial report from the GracefulStop handler.
    self._report = report
    report.setdefault("summary", {})["discovery-sources"] = {name: len(items) for name, items in discovery_sources.items()}
    report["summary"]["discovered-assets-after-deduplication"] = len(raw_assets)
    self.apply_theharvester_summary(
        report=report, target_domain=target_domain, raw_json_path=raw_harvester_json_path,
        raw_harvester_json=raw_harvester_json, converted_assets=harvester_assets,
        api_sources=theharvester_api_sources, returncode=harvester_returncode,
    )
    self.persist_report(report, output_path, enforce_limits=False)
    self._emit("stage-completed", stage="standardization")

    web_stage_stats: Dict[str, Any] = {}
    supplement_stats: Dict[str, Any] = {}
    try:
        resolved_http_targets = self.collect_resolved_http_targets(report, target_domain)
        httpx_block = LiveBlock("PIPELINE 2/6 · WEB DISCOVERY / entry validation", [
            f"targets     : {len(resolved_http_targets)}",
            f"status-filter: {run_config.status_filter_display}",
            f"workers     : {get_httpx_workers()}",
            "command     : httpx -json -probe -status-code -ip -location -fr -include-chain -silent",
        ])
        httpx_block.open()
        self._emit("stage-started", stage="httpx-validation", targets=len(resolved_http_targets))
        httpx_stats = self.execute_parallel_stage(
            items=resolved_http_targets, worker_count=get_httpx_workers(),
            task_func=lambda target: self.run_httpx_single(target, tool_paths["httpx"]),
            on_result=lambda target, payload: self.apply_httpx_single_result(report, target, payload),
            output_path=output_path, report=report, submit_delay=self.get_httpx_submit_delay(), live_block=httpx_block,
        )
        removed_hosts = self.apply_http_status_filter(report, run_config.status_codes, include_urls=False)
        httpx_block.close([f"processed   : {httpx_stats['done']}/{httpx_stats['total']}", f"errors      : {httpx_stats['failed']}", f"status-marked: {removed_hosts}"])
        self._emit("stage-completed", stage="httpx-validation", processed=httpx_stats["done"], errors=httpx_stats["failed"])
        run_journal.artifact("02-entry-validation", {"ips": report.get("ips", []), "unresolved": report.get("unresolved-assets", []), "httpx": httpx_stats})

        self._emit("stage-started", stage="web-discovery")
        web_result = self.run_web_discovery_stage(report, target_domain, run_config, output_path)
        web_stage_stats = self.run_web_candidate_standardization_stage(
            report, web_result, run_config, output_path, tool_paths["httpx"], target_domain
        )
        self._emit(
            "stage-completed", stage="web-discovery",
            accepted=web_stage_stats.get("accepted", 0), unresolved=web_stage_stats.get("unresolved", 0),
            outcome="failed" if report.get("summary", {}).get("web-discovery", {}).get("error") else ("skipped" if web_result is None else ("limited" if web_result.coverage_limits else "completed")),
        )

        run_journal.artifact("02-web", {"summary": report.get("summary", {}).get("web-discovery", {}), "observations": report.get("web-observations", {}), "provenance": report.get("asset-provenance", [])})
        if view is not None:
            stats = web_result.stats if web_result is not None else report.get("summary", {}).get("web-discovery", {})
            view.finish([f"Entry points checked : {httpx_stats['done']}/{httpx_stats['total']}",
                         f"Seeds : {report.get('summary', {}).get('web-discovery', {}).get('seeds', 0)}",
                         f"Pages processed : {stats.get('pages-processed', 0)}",
                         f"Artifacts inspected : {stats.get('artifacts-inspected', 0)}",
                         f"Address observations : {stats.get('address-observations', 0)}",
                         f"URL references : {stats.get('relevant-urls', 0)}",
                         "References may be unverified; HTTP filtering applies to the final URL report.",
                         f"New host candidates : {stats.get('new-asset-candidates', 0)}",
                         f"Accepted candidates : {web_stage_stats.get('accepted', 0)}"],
                        status="Failed — partial or no web results" if report.get("summary", {}).get("web-discovery", {}).get("error") else ("Completed — limited coverage" if web_result is not None and web_result.coverage_limits else ("Completed" if web_result is not None else "Skipped or unavailable")))
            view.begin(3, "ACTIVE DNS DISCOVERY", "Gobuster" if run_config.dns_bruteforce_enabled else "Disabled by configuration")

        # ----------------------------------------------------------
        # Stage 3/6 · Active DNS Discovery (only when the user selected
        # it). New permitted entry points receive controlled additional
        # processing within the remaining web-discovery budget.
        if run_config.dns_bruteforce_enabled:
            self._emit("stage-started", stage="active-dns")
            supplement_stats = self.run_active_dns_discovery_stage(
                report, target_domain, run_config, output_path, tool_paths, discovery_sources,
            )
            # The source summary reflects the stage-3 contribution too.
            report.setdefault("summary", {}).setdefault("discovery-sources", {})["dns-bruteforce"] = (
                len(discovery_sources.get("dns-bruteforce", []))
            )
            self._emit(
                "stage-completed", stage="active-dns",
                found=supplement_stats.get("found", 0), accepted=supplement_stats.get("accepted", 0),
            )

        run_journal.artifact("03-active-dns", {"enabled": run_config.dns_bruteforce_enabled, "stats": supplement_stats, "candidates": discovery_sources.get("dns-bruteforce", []), "web-observations": report.get("web-observations", {})})
        if view is not None:
            supplement = report.get("summary", {}).get("web-discovery", {}).get("supplement", {})
            view.finish([f"Candidates found : {supplement_stats.get('found', 0)}",
                         f"Accepted candidates : {supplement_stats.get('accepted', 0)}",
                         f"Supplement pages : {supplement.get('pages-processed', 0)}",
                         f"Supplement artifacts : {supplement.get('artifacts-inspected', 0)}"],
                        status="Completed" if run_config.dns_bruteforce_enabled else "Skipped")
            view.begin(4, "ASSET RELATION GRAPH")

        # ----------------------------------------------------------
        # Stage 4/6 · Merge, normalization and the final infrastructure
        # graph: every discovery source has contributed by now.
        self._emit("stage-started", stage="relation-graph")
        ip_groups = self.build_ip_group_map(report["ips"])
        ip_targets = list(ip_groups.keys())
        print_block("PIPELINE 4/6 · ASSET RELATION GRAPH", [
            f"ip-groups   : {len(ip_targets)}",
            f"domains     : {sum(len(g.get('domains', [])) for g in report.get('ips', []))}",
            f"subdomains  : {sum(len(g.get('subdomains', [])) for g in report.get('ips', []))}",
            f"web-candidates: {web_stage_stats.get('accepted', 0) + supplement_stats.get('accepted', 0)}",
            "relation     : IP -> Domain -> Subdomain",
        ])
        self._emit("stage-completed", stage="relation-graph", ip_groups=len(ip_targets))
        run_journal.artifact("04-graph", {"ips": report.get("ips", []), "unresolved": report.get("unresolved-assets", []), "unmapped": report.get("unmapped-assets", [])})
        if view is not None:
            view.finish([f"Unique IP groups : {len(ip_targets)}",
                         f"Unresolved assets : {len(report.get('unresolved-assets', []))}",
                         "Unresolved: no confirmed IP association; retained for review."])
    finally:
        self.close_web_discovery_session()

    # --------------------------------------------------------------
    # Stage 5/6 · CDN/cloud/WAF classification and port enrichment
    # over the final graph.
    if view is not None:
        view.begin(5, "INFRASTRUCTURE ENRICHMENT")
    self._emit("stage-started", stage="enrichment", ips=len(ip_targets))
    cdn_map: Dict[str, List[Dict[str, Any]]] = {}
    cdn_block = LiveBlock("PIPELINE 5/6 · IP enrichment / cdncheck", [f"ips        : {len(ip_targets)}", f"workers    : {get_cdncheck_workers()}"])
    cdn_block.open()
    cdn_stats = self.execute_parallel_stage(
        items=ip_targets, worker_count=get_cdncheck_workers(),
        task_func=lambda ip_value: self.run_cdncheck_single(ip_value, tool_paths["cdncheck"]),
        on_result=lambda ip_value, records: self.apply_cdncheck_single_result(report, cdn_map, ip_value, records),
        output_path=output_path, report=report, live_block=cdn_block,
    )
    cdn_block.close([f"processed  : {cdn_stats['done']}/{cdn_stats['total']}", f"errors     : {cdn_stats['failed']}"])

    run_port_ips = []
    for ip in ip_targets:
        group = next((g for g in report.get("ips", []) if isinstance(g, dict) and g.get("ip") == ip), {})
        if self.port_scan_skip_reason(group, cdn_map.get(ip, [])) is None:
            run_port_ips.append(ip)
    self.initialize_port_scan_notes(report, cdn_map, run_port_ips)
    nmap_workers = min(get_ports_workers(), 2) if run_config.full_scan else get_ports_workers()
    if run_config.full_scan:
        command_display = self.format_command([
            tool_paths["nmap"], "-Pn", "-n", "-p-", "-T4", "--min-rate", "1000",
            "--max-retries", "2", "--host-timeout", "15m", "-oX", "-", "<ip>",
        ]) + " -> -sV only on discovered open ports"
    else:
        command_display = self.format_command([
            tool_paths["nmap"], "-Pn", "-n", "-sV", "-T4", "--max-retries", "2",
            "--host-timeout", "10m", "-p", run_config.ports_csv, "-oX", "-", "<ip>",
        ])
    nmap_block = LiveBlock("PIPELINE 5/6 · IP enrichment / nmap", [
        f"scan-ips   : {len(run_port_ips)}", f"skipped-cdn: {len(ip_targets)-len(run_port_ips)}",
        f"ports      : {run_config.ports_display}",
        f"workers    : {nmap_workers}",
        f"command    : {command_display}",
    ])
    nmap_block.open()
    nmap_stats = self.execute_parallel_stage(
        items=run_port_ips, worker_count=nmap_workers,
        task_func=lambda ip_value: self.run_nmap_single(ip_value, tool_paths["nmap"], run_config),
        on_result=lambda ip_value, records: self.apply_ports_single_result(report, ip_value, records),
        output_path=output_path, report=report, live_block=nmap_block,
    )
    nmap_block.close([f"processed  : {nmap_stats['done']}/{nmap_stats['total']}", f"errors     : {nmap_stats['failed']}"])
    self._emit(
        "stage-completed", stage="enrichment",
        port_scans=nmap_stats["done"], skipped=len(ip_targets) - len(run_port_ips),
    )

    run_journal.artifact("05-enrichment", {"ips": report.get("ips", []), "cdncheck": cdn_stats, "nmap": nmap_stats})
    if view is not None:
        view.finish_enrichment(len(ip_targets), cdn_stats, nmap_stats,
                               report.get("ips", []), len(run_port_ips))

    # --------------------------------------------------------------
    # Stage 6/6 · Final report.
    self.update_runtime_summary(report, cdn_map, run_port_ips, resolved_http_targets + web_stage_stats.get("httpx-targets", []) + supplement_stats.get("httpx-targets", []))
    if view is None:
        print_block("PIPELINE 6/6 · REPORT GENERATION", ["assets       : normalized", "relations    : generated", "port-bindings: generated", "format       : assets + relations + portBindings + unresolvedPorts"])
    self._emit("stage-completed", stage="report")
    report["events"] = self.events.snapshot()
    return report


