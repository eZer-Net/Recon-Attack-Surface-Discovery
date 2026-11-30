"""Standardization stage component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import concurrent.futures as cf
import socket
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.infrastructure import runtime
from recon_attack_surface_discovery.infrastructure.configuration import get_dns_workers
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.scope import TargetScope
from recon_attack_surface_discovery.web_discovery import normalization as web_normalization
from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryResult
from recon_attack_surface_discovery.shared.errors import GracefulStop
from recon_attack_surface_discovery.shared.models import RunConfig


from typing import Protocol

from recon_attack_surface_discovery.shared.contracts import BlockFactory

class StandardizationStageOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _emit: Callable[..., Any]
    _merge_web_asset_into_groups: Callable[..., Any]
    _reverse_dns_in_scope: Callable[..., Any]
    _target_scope: TargetScope
    annotate_wildcard_asset: Callable[..., Any]
    append_unique_httpx_asset: Callable[..., Any]
    apply_http_status_filter: Callable[..., Any]
    apply_httpx_single_result: Callable[..., Any]
    build_direct_ip_asset_entry: Callable[..., Any]
    build_httpx_asset_entry: Callable[..., Any]
    build_ip_group_map: Callable[..., Any]
    empty_ip_group: Callable[..., Any]
    execute_parallel_stage: Callable[..., Any]
    extract_asset_host: Callable[..., Any]
    flush_asset_provenance: Callable[..., Any]
    format_standardization_progress: Callable[..., Any]
    get_httpx_submit_delay: Callable[..., Any]
    get_wildcard_dns_ips: Callable[..., Any]
    host_in_target_scope: Callable[..., Any]
    init_report: Callable[..., Any]
    input_service: InputService
    iter_httpx_assets: Callable[..., Any]
    merge_asset_notes: Callable[..., Any]
    merge_observed_ip_observations: Callable[..., Any]
    persist_report: Callable[..., Any]
    record_asset_provenance: Callable[..., Any]
    run_httpx_single: Callable[..., Any]
    update_asset_provenance_status: Callable[..., Any]


def run_standardization_stage(
    self: StandardizationStageOperations,
    raw_assets: List[Dict[str, Any]],
    run_config: RunConfig,
    output_path: Any,
    target_domain: Optional[str] = None,
    *, LiveBlock: BlockFactory
) -> Tuple[Dict[str, Any], List[Any], Dict[str, int], Dict[str, int]]:
    total = len(raw_assets)
    stage_block = LiveBlock(
        "PIPELINE 2/6 · WEB DISCOVERY / entry preparation (merge, DNS, normalization)",
        [
            f"assets      : {total}",
            "dependency  : ip -> domain -> subdomain",
            "command    : internal Python normalization + socket.getaddrinfo(host)",
        ],
    )
    stage_block.open()

    normalized_assets: List[Any] = []
    resolve_cache: Dict[str, Optional[List[str]]] = {}
    assets_by_type: Dict[str, int] = {"ip": 0, "domain": 0, "subdomain": 0}
    linked_to_ip = 0
    unresolved_assets = 0
    invalid_unresolved: List[Dict[str, Any]] = []
    wildcard_ips = self.get_wildcard_dns_ips(target_domain)

    # Pass 1: normalize every record first, then resolve the distinct
    # host set in parallel. System getaddrinfo is sequential per call
    # and has no timeout, so large OSINT/CT candidate lists used to
    # resolve strictly serially; results are consumed in submission
    # order to keep resolution order deterministic.
    for index, item in enumerate(raw_assets, start=1):
        if runtime.STOP_REQUESTED:
            raise GracefulStop()
        try:
            asset = self.input_service.normalize_asset_record(item, index=index)
        except Exception:
            # Sibling passes tolerate malformed records; the initial pass
            # must not die on one bad discovery record either. The fact
            # survives as an unresolved asset.
            unresolved_assets += 1
            invalid_unresolved.append({
                "target": str(item.get("value", "")) if isinstance(item, dict) else str(item),
                "target-type": str(item.get("type", "subdomain")) if isinstance(item, dict) else "subdomain",
                "reason": "invalid-asset-record",
            })
            continue
        assets_by_type[asset.target_type] = assets_by_type.get(asset.target_type, 0) + 1
        if asset.target_type != "ip":
            resolve_cache.setdefault(asset.scan_host, None)
        normalized_assets.append(asset)

    _resolve_hosts_in_parallel(self, resolve_cache)

    # Pass 2: attach DNS answers. Every resolved address of an in-scope
    # host feeds the IP trust pool used below.
    resolved_ip_pool: set[str] = set()
    for index, asset in enumerate(normalized_assets):
        if asset.target_type == "ip":
            asset = replace(asset, target_ip=asset.target, target_ips=(asset.target,))
            linked_to_ip += 1
            normalized_assets[index] = asset
            stage_block.update(self.format_standardization_progress(index + 1, total, linked_to_ip, unresolved_assets))
            continue
        addresses = resolve_cache.get(asset.scan_host) or []
        if addresses:
            linked_to_ip += 1
            resolved_ip_pool.update(addresses)
            if wildcard_ips and set(addresses) <= set(wildcard_ips):
                asset = self.annotate_wildcard_asset(asset)
        else:
            unresolved_assets += 1
        asset = replace(
            asset,
            target_ip=addresses[0] if addresses else None,
            target_ips=tuple(addresses),
        )
        normalized_assets[index] = asset
        stage_block.update(self.format_standardization_progress(index + 1, total, linked_to_ip, unresolved_assets))

    # IP trust policy: a discovered IP literal becomes an IP group only
    # when this run links it to the target scope — it appeared as a
    # resolved address of an in-scope host, or its reverse DNS answers
    # with an in-scope name. Everything else keeps the discovery fact as
    # an unresolved observation and never reaches the graph/export.
    demoted_unresolved: List[Dict[str, Any]] = []
    if target_domain:
        kept: List[Any] = []
        for asset in normalized_assets:
            if asset.target_type != "ip":
                kept.append(asset)
                continue
            if set(asset.target_ips) & resolved_ip_pool:
                kept.append(asset)
                continue
            if self._reverse_dns_in_scope(asset.target, target_domain):
                kept.append(asset)
                continue
            demoted_unresolved.append({
                "target": asset.target,
                "target-type": "ip",
                "notes": "; ".join(part for part in (asset.notes, "ip-not-linked-to-target-scope") if part),
                "reason": "ip-not-linked-to-target-scope",
                "result-httpx": [{"status": "not-run", "reason": "ip-not-linked-to-target-scope"}],
            })
        normalized_assets = kept

    dependency_stats = self.input_service.analyze_dependency_state(normalized_assets)
    report = self.init_report(normalized_assets, run_config, target_domain)
    if wildcard_ips:
        report.setdefault("summary", {})["wildcard-dns-ips"] = wildcard_ips
    if demoted_unresolved:
        report.setdefault("unresolved-assets", []).extend(demoted_unresolved)
        report.setdefault("summary", {})["ip-candidates-demoted-to-observations"] = len(demoted_unresolved)
    if invalid_unresolved:
        report.setdefault("unresolved-assets", []).extend(invalid_unresolved)
    self.persist_report(report, output_path, enforce_limits=False)

    stage_block.close(
        [
            f"processed   : {total}/{total}",
            f"total-ip    : {assets_by_type.get('ip', 0)}",
            f"total-domain: {assets_by_type.get('domain', 0)}",
            f"total-subdomain : {assets_by_type.get('subdomain', 0)}",
            f"total-url   : {assets_by_type.get('url', 0)}",
            f"unique-ip-groups : {dependency_stats['ip_groups']}",
            f"unresolved-assets: {dependency_stats['unresolved_assets']}",
        ]
    )
    return report, normalized_assets, assets_by_type, dependency_stats


def _resolve_hosts_in_parallel(
    self: StandardizationStageOperations,
    resolve_cache: Dict[str, Optional[List[str]]],
) -> None:
    """Fill pending cache entries concurrently; deterministic order."""
    pending = [host for host, value in resolve_cache.items() if value is None]
    if not pending:
        return
    workers = max(1, min(get_dns_workers(), len(pending)))
    if workers == 1:
        for host in pending:
            if runtime.STOP_REQUESTED:
                raise GracefulStop()
            resolve_cache[host] = self.input_service.resolve_host_addresses(host)
        return
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [(host, pool.submit(self.input_service.resolve_host_addresses, host)) for host in pending]
        for host, future in futures:
            try:
                resolve_cache[host] = future.result()
            except Exception:
                # A resolution failure never crashes standardization;
                # the host stays unresolved like a provider miss.
                resolve_cache[host] = []


def _reverse_dns_in_scope(self: StandardizationStageOperations, ip_value: str, target_domain: str) -> bool:
    """True when the address answers reverse DNS with an in-scope name."""
    try:
        answers = socket.gethostbyaddr(str(ip_value).strip())
    except Exception:
        return False
    if not answers:
        return False
    names = [answers[0], *(answers[1] if len(answers) > 1 and isinstance(answers[1], (list, tuple)) else [])]
    for raw in names:
        hostname = str(raw).strip().lower().rstrip(".")
        if not hostname:
            continue
        if self.host_in_target_scope(hostname, target_domain):
            return True
    return False


def merge_additional_assets_into_report(
    self: StandardizationStageOperations,
    report: Dict[str, Any],
    raw_assets: List[Dict[str, Any]],
    run_config: RunConfig,
    target_domain: Optional[str],
    source_label: str,
) -> Dict[str, Any]:
    """Normalize, DNS-resolve and merge additional discovered assets
    (e.g. from Active DNS Discovery) into the existing IP groups.

    Discovery facts survive: a host that does not resolve is recorded
    under unresolved-assets, never dropped. Returns per-outcome stats
    and the list of newly resolved HTTP targets."""
    stats: Dict[str, Any] = {"accepted": 0, "unresolved": 0, "new_targets": []}
    if not raw_assets:
        return stats
    groups_by_ip = self.build_ip_group_map(report["ips"])
    wildcard_ips = self.get_wildcard_dns_ips(target_domain)
    resolve_cache: Dict[str, List[str]] = {}
    for index, item in enumerate(raw_assets, start=1):
        if runtime.STOP_REQUESTED:
            raise GracefulStop()
        try:
            asset = self.input_service.normalize_asset_record(item, index=index)
        except Exception:
            stats["unresolved"] += 1
            report.setdefault("unresolved-assets", []).append({
                "target": str(item.get("value", "")),
                "target-type": str(item.get("type", "subdomain")),
                "notes": "; ".join(part for part in (str(item.get("notes", "")), f"{source_label.lower()}-candidate-invalid") if part),
                "reason": "invalid-asset-record",
            })
            continue
        if asset.target_type == "ip":
            asset = replace(asset, target_ip=asset.target, target_ips=(asset.target,))
            self._merge_web_asset_into_groups(report, asset, groups_by_ip)
            stats["accepted"] += 1
            continue
        # DNS-candidate admission: a discovered name outside the target
        # scope stays a recorded observation, never an active target.
        if target_domain and not self.host_in_target_scope(asset.scan_host, target_domain):
            self._target_scope.deny(asset.scan_host, "dns-candidate")
            self._emit("scope-denied", purpose="dns-candidate", host=asset.scan_host)
            stats["unresolved"] += 1
            report.setdefault("unresolved-assets", []).append({
                "target": asset.target,
                "target-type": asset.target_type,
                "notes": "; ".join(part for part in (asset.notes, "outside-target-scope") if part),
                "reason": "outside-target-scope",
            })
            continue
        if asset.scan_host not in resolve_cache:
            resolve_cache[asset.scan_host] = self.input_service.resolve_host_addresses(asset.scan_host)
        addresses = resolve_cache.get(asset.scan_host) or []
        if addresses:
            if wildcard_ips and set(addresses) <= set(wildcard_ips):
                if run_config.allow_wildcard_candidates:
                    asset = self.annotate_wildcard_asset(asset)
                else:
                    # Wildcard-only resolution: any random label resolves
                    # here, so the candidate is not confirmed to exist.
                    # The fact stays as an unresolved observation.
                    stats["unresolved"] += 1
                    report.setdefault("unresolved-assets", []).append({
                        "target": asset.target,
                        "target-type": asset.target_type,
                        "notes": "; ".join(part for part in (asset.notes, "wildcard-dns-unconfirmed") if part),
                        "reason": "wildcard-dns-unconfirmed",
                    })
                    continue
            asset = replace(
                asset,
                target_ip=addresses[0] if addresses else None,
                target_ips=tuple(addresses),
            )
            self._merge_web_asset_into_groups(report, asset, groups_by_ip)
            stats["new_targets"].append(asset.target)
            stats["accepted"] += 1
        else:
            stats["unresolved"] += 1
            report.setdefault("unresolved-assets", []).append({
                "target": asset.target,
                "target-type": asset.target_type,
                "notes": "; ".join(part for part in (asset.notes, f"{source_label.lower()}-candidate-unresolved") if part),
                "reason": "dns-not-resolved",
            })
    summary = report.setdefault("summary", {})
    summary["domains-total"] = sum(len(group.get("domains", [])) for group in report.get("ips", []))
    summary["subdomains-total"] = sum(len(group.get("subdomains", [])) for group in report.get("ips", []))
    summary["ip-groups-total"] = len(report.get("ips", []))
    return stats


def run_web_candidate_standardization_stage(
    self: StandardizationStageOperations,
    report: Dict[str, Any],
    web_result: Optional[WebDiscoveryResult],
    run_config: RunConfig,
    output_path: Any,
    httpx_path: str,
    target_domain: Optional[str] = None,
    pass_label: str = "web-discovery",
    *, LiveBlock: BlockFactory, get_httpx_workers: Any
) -> Dict[str, Any]:
    """Normalize, dedup, DNS-resolve and HTTP-validate the assets
    discovered by web discovery, then merge them into the IP groups.

    Provenance of every converted observation is preserved
    structurally (asset-provenance section) and in the notes. Observed
    IPs are NOT converted into assets here: they stay diagnostic
    records in web-observations."""
    stage_number = "3/6" if pass_label.startswith("active-dns") else "2/6"
    stats: Dict[str, Any] = {"candidates": 0, "accepted": 0, "already-known": 0, "unresolved": 0, "httpx-targets": []}
    if web_result is None:
        return stats

    stage_block = LiveBlock(
        f"PIPELINE {stage_number} · STANDARDIZATION / web candidates ({pass_label})",
        [
            "command    : internal normalization + socket.getaddrinfo(host) + httpx",
        ],
    )
    stage_block.open()

    existing_hosts: set[str] = set()
    host_entries: Dict[str, Dict[str, Any]] = {}
    groups_by_ip = self.build_ip_group_map(report["ips"])
    for ip_value, group in groups_by_ip.items():
        for key in ("domains", "subdomains"):
            for entry in group.get(key, []):
                host = self.extract_asset_host(str(entry.get("target", "")))
                if host:
                    existing_hosts.add(host.lower())
                    host_entries[host.lower()] = entry
    for item in report.get("unresolved-assets", []):
        if isinstance(item, dict):
            host = self.extract_asset_host(str(item.get("target", "")))
            if host:
                existing_hosts.add(host.lower())

    raw_new_assets: List[Dict[str, Any]] = []
    provenance_rows: List[Dict[str, Any]] = []
    seen_provenance: set[Tuple[str, str, str]] = set()
    for candidate in web_result.candidates:
        stats["candidates"] += 1
        value = candidate.value.strip().lower()
        source_url = web_normalization.report_safe_url(candidate.source_url)
        depth_note = ""
        if candidate.page_depth is not None or candidate.artifact_depth is not None:
            depth_note = f"; depths p{candidate.page_depth if candidate.page_depth is not None else 'unlimited'}/a{candidate.artifact_depth if candidate.artifact_depth is not None else 'unlimited'}"
        notes = f"web-discovery; via {candidate.discovery_method}; source: {source_url or 'n/a'}{depth_note}"
        if value in existing_hosts:
            stats["already-known"] += 1
            # Re-discovery keeps the independent source: the known
            # entry inherits the new method, provenance rows persist.
            entry = host_entries.get(value)
            if entry is not None:
                self.merge_asset_notes(entry, {"notes": f"also via {candidate.discovery_method} ({source_url or 'n/a'})"})
            self.record_asset_provenance(
                report, provenance_rows, seen_provenance,
                target=candidate.value, asset_type=candidate.kind,
                detected_by=candidate.source_type, detection_method=candidate.discovery_method,
                source_url=source_url, page_depth=candidate.page_depth,
                artifact_depth=candidate.artifact_depth, confirmation_status="already-confirmed",
                pass_label=pass_label,
            )
            continue
        self.record_asset_provenance(
            report, provenance_rows, seen_provenance,
            target=candidate.value, asset_type=candidate.kind,
            detected_by=candidate.source_type, detection_method=candidate.discovery_method,
            source_url=source_url, page_depth=candidate.page_depth,
            artifact_depth=candidate.artifact_depth, confirmation_status="pending-dns",
            pass_label=pass_label,
        )
        raw_new_assets.append({
            "value": candidate.value,
            "type": candidate.kind,
            "notes": notes,
        })

    # Flush the stage's provenance rows before DNS confirmation so the
    # pending rows receive their status in place during the loop below.
    self.flush_asset_provenance(report, provenance_rows)

    wildcard_ips = self.get_wildcard_dns_ips(target_domain)
    new_targets: List[str] = []
    resolve_cache: Dict[str, List[str]] = {}
    for item in raw_new_assets:
        if runtime.STOP_REQUESTED:
            raise GracefulStop()
        try:
            asset = self.input_service.normalize_asset_record(item, index=stats["candidates"] + 1)
        except Exception:
            stats["unresolved"] += 1
            continue
        if asset.target_type == "ip":
            asset = replace(asset, target_ip=asset.target, target_ips=(asset.target,))
            self._merge_web_asset_into_groups(report, asset, groups_by_ip)
            stats["accepted"] += 1
            continue
        # DNS-candidate admission: the engine only proposes in-scope
        # hosts, the standardization re-verifies before any network use.
        if target_domain and not self.host_in_target_scope(asset.scan_host, target_domain):
            stats["unresolved"] += 1
            self.update_asset_provenance_status(report, asset.target, "outside-target-scope")
            report.setdefault("unresolved-assets", []).append({
                "target": asset.target,
                "target-type": asset.target_type,
                "notes": "; ".join(part for part in (asset.notes, "outside-target-scope") if part),
                "reason": "outside-target-scope",
            })
            continue
        if asset.scan_host not in resolve_cache:
            resolve_cache[asset.scan_host] = self.input_service.resolve_host_addresses(asset.scan_host)
        addresses = resolve_cache.get(asset.scan_host) or []
        confirmation = "dns-resolved" if addresses else "dns-not-resolved"
        if addresses and wildcard_ips and set(addresses) <= set(wildcard_ips) and not run_config.allow_wildcard_candidates:
            # Wildcard-only resolution: any random label resolves here,
            # so the candidate is not confirmed to exist. Skipped from
            # HTTP probing; provenance keeps the demoted status.
            self.update_asset_provenance_status(report, asset.target, "wildcard-dns-unconfirmed")
            stats["unresolved"] += 1
            report.setdefault("unresolved-assets", []).append({
                "target": asset.target,
                "target-type": asset.target_type,
                "notes": "; ".join(part for part in (asset.notes, "wildcard-dns-unconfirmed") if part),
                "reason": "wildcard-dns-unconfirmed",
            })
            continue
        self.update_asset_provenance_status(report, asset.target, confirmation)
        if addresses:
            if wildcard_ips and set(addresses) <= set(wildcard_ips):
                asset = self.annotate_wildcard_asset(asset)
            asset = replace(
                asset,
                target_ip=addresses[0] if addresses else None,
                target_ips=tuple(addresses),
            )
            self._merge_web_asset_into_groups(report, asset, groups_by_ip)
            existing_hosts.add(asset.target.lower())
            new_targets.append(asset.target)
            stats["accepted"] += 1
        else:
            stats["unresolved"] += 1
            report.setdefault("unresolved-assets", []).append({
                "target": asset.target,
                "target-type": asset.target_type,
                "notes": "; ".join(part for part in (asset.notes, "web-discovery-candidate-unresolved") if part),
                "reason": "dns-not-resolved",
            })

    stage_block.close([
        f"candidates  : {stats['candidates']}",
        f"accepted    : {stats['accepted']}",
        f"already-known: {stats['already-known']}",
        f"unresolved  : {stats['unresolved']}",
    ])

    if new_targets:
        httpx_block = LiveBlock(f"PIPELINE {stage_number} · web candidate validation", [
            f"targets     : {len(new_targets)}",
            f"workers     : {get_httpx_workers()}",
        ])
        httpx_block.open()
        httpx_stats = self.execute_parallel_stage(
            items=new_targets, worker_count=get_httpx_workers(),
            task_func=lambda target: self.run_httpx_single(target, httpx_path),
            on_result=lambda target, payload: self.apply_httpx_single_result(report, target, payload),
            output_path=output_path, report=report, submit_delay=self.get_httpx_submit_delay(), live_block=httpx_block,
        )
        removed = self.apply_http_status_filter(report, run_config.status_codes, include_urls=False)
        httpx_block.close([
            f"processed   : {httpx_stats['done']}/{httpx_stats['total']}",
            f"errors      : {httpx_stats['failed']}",
            f"status-marked: {removed}",
        ])
        stats["httpx-filtered-out"] = removed

    if web_result.observed_ips:
        self.merge_observed_ip_observations(report, web_result.observed_ips)

    summary = report.setdefault("summary", {})
    summary["domains-total"] = sum(len(group.get("domains", [])) for group in report.get("ips", []))
    summary["subdomains-total"] = sum(len(group.get("subdomains", [])) for group in report.get("ips", []))
    summary["ip-groups-total"] = len(report.get("ips", []))
    if pass_label == "web-discovery":
        summary["web-discovery-candidates-total"] = stats["candidates"]
    else:
        summary["web-discovery-candidates-total"] = summary.get("web-discovery-candidates-total", 0) + stats["candidates"]
    stats["httpx-targets"] = new_targets
    return stats


def _merge_web_asset_into_groups(
    self: StandardizationStageOperations,
    report: Dict[str, Any],
    asset: Any,
    groups_by_ip: Dict[str, Dict[str, Any]],
) -> None:
    """Append one normalized asset into the existing report IP groups."""
    if asset.target_type == "ip":
        group = groups_by_ip.get(asset.target)
        if group is None:
            group = self.empty_ip_group(asset.target)
            report.setdefault("ips", []).append(group)
            groups_by_ip[asset.target] = group
        entry = self.build_direct_ip_asset_entry(asset)
        if not any(str(existing.get("target", "")).strip().lower() == asset.target.lower() for existing in group["input-ip-assets"]):
            group["input-ip-assets"].append(entry)
        return
    addresses = tuple(getattr(asset, "target_ips", ()) or ()) or ((asset.target_ip,) if asset.target_ip else ())
    for address in addresses:
        group = groups_by_ip.get(address)
        if group is None:
            group = self.empty_ip_group(address)
            report.setdefault("ips", []).append(group)
            groups_by_ip[address] = group
        key = "domains" if asset.target_type == "domain" else "subdomains"
        self.append_unique_httpx_asset(group[key], self.build_httpx_asset_entry(asset))


def collect_resolved_http_targets(self: StandardizationStageOperations, report: Dict[str, Any], target_domain: Optional[str] = None) -> List[str]:
    """HTTPX admission: only hosts inside the target scope are ever
    probed. Discovering an address is never an automatic permission to
    connect to it — an out-of-scope asset stays a recorded observation
    (scope-admissions diagnostics), never an HTTP target."""
    targets: List[str] = []
    seen: set[str] = set()
    denied: List[str] = []
    for asset in self.iter_httpx_assets(report):
        target = str(asset.get("target", "")).strip()
        if not target or target in seen:
            continue
        if target_domain and not self.host_in_target_scope(target, target_domain):
            denied.append(target)
            self._target_scope.deny(target, "httpx-probe")
            self._emit("scope-denied", purpose="httpx-probe", host=target)
            continue
        seen.add(target)
        targets.append(target)
    if denied:
        admissions = report.setdefault("scope-admissions", {})
        rejected = admissions.setdefault("httpx-denied", [])
        for target in denied:
            if target not in rejected:
                rejected.append(target)
    return targets


def host_in_target_scope(self: StandardizationStageOperations, host: str, target_domain: str) -> bool:
    """Boundary-aware membership, delegated to the central scope
    authority: api.example.com is inside example.com; notexample.com
    is not. A direct call with an explicit domain evaluates that
    domain even when the run's authority was built for another."""
    normalized_domain = str(target_domain or "").strip().lower().rstrip(".")
    if normalized_domain != self._target_scope.target_domain:
        return TargetScope(normalized_domain).contains_host(host)
    return self._target_scope.contains_host(host)


