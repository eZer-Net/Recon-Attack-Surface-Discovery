"""Standardization data services.

Asset merging, dedup, IP-group construction, HTTPX result application,
status filtering and runtime summary computation. Operates on plain
report dictionaries passed by the orchestration layer.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.shared.models import RunConfig
from recon_attack_surface_discovery.shared.normalization import extract_asset_host


from recon_attack_surface_discovery.services.enrichment import empty_cdncheck_record, first_cdn_reason, has_cdn_detection, should_skip_ports_for_cdn
from recon_attack_surface_discovery.services.graph import httpx_status_code, iter_httpx_assets
def init_report(assets: List[Any], run_config: RunConfig, target_domain: Optional[str] = None) -> Dict[str, Any]:
    groups, unresolved_assets, unmapped_assets = build_dependency_groups(assets, target_domain)
    summary = {
        "mode": "ip-centric",
        "generated-at": dt.datetime.now().isoformat(timespec="seconds"),
        "assets-total": len(assets),
        "domains-total": sum(1 for asset in assets if asset.target_type == "domain"),
        "subdomains-total": sum(1 for asset in assets if asset.target_type == "subdomain"),
        "direct-ip-inputs-total": sum(1 for asset in assets if asset.target_type == "ip"),
        "ip-groups-total": len(groups),
        "unresolved-assets-total": len(unresolved_assets),
        "unmapped-assets-total": len(unmapped_assets),
        "ports-scanned": "1-65535" if run_config.full_scan else run_config.ports,
        "full-port-scan": run_config.full_scan,
        "port-state-filter": run_config.port_states,
        "cdncheck-enabled": True,
        "cdncheck-matched-ip-groups": 0,
        "ports-stage-ran-for-ip-groups": 0,
        "httpx-stage-ran-for-targets": 0,
        "ip-groups-skipped-by-cdn": 0,
    }
    return {
        "summary": summary,
        "ips": groups,
        "unresolved-assets": unresolved_assets,
        "unmapped-assets": unmapped_assets,
    }


def build_dependency_groups(
    assets: List[Any],
    target_domain: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    groups_by_ip: Dict[str, Dict[str, Any]] = {}
    unresolved_assets: List[Dict[str, Any]] = []
    unmapped_assets: List[Dict[str, Any]] = []

    for asset in assets:
        if asset.target_type == "ip":
            group = groups_by_ip.setdefault(asset.target, empty_ip_group(asset.target))
            group["input-ip-assets"].append(build_direct_ip_asset_entry(asset))
            continue

        addresses = tuple(getattr(asset, "target_ips", ()) or ())
        if not addresses and asset.target_ip:
            addresses = (asset.target_ip,)
        if not addresses:
            unresolved_assets.append(build_unresolved_asset_entry(asset))
            continue

        for address in addresses:
            group = groups_by_ip.setdefault(address, empty_ip_group(address))
            if asset.target_type == "domain":
                append_unique_httpx_asset(group["domains"], build_httpx_asset_entry(asset))
            elif asset.target_type == "subdomain":
                append_unique_httpx_asset(group["subdomains"], build_httpx_asset_entry(asset))
            else:
                unmapped_assets.append(build_unmapped_asset_entry(asset, "unsupported-target-type"))

    return list(groups_by_ip.values()), unresolved_assets, unmapped_assets


def empty_ip_group(ip_value: str) -> Dict[str, Any]:
    return {
        "ip": ip_value,
        "input-ip-assets": [],
        "domains": [],
        "subdomains": [],
        "result-cdncheck": [],
        "result-ports": [],
    }


def build_direct_ip_asset_entry(asset: Any, origin: str = "discovery") -> Dict[str, Any]:
    """One direct-IP entry with its address origin.

    The origin separates what the user explicitly asked for
    ("user-input") from what discovery sources found ("discovery"):
    a discovered address is a fact, not a permission."""
    entry: Dict[str, Any] = {"target": asset.target, "origin": origin}
    if asset.notes:
        entry["notes"] = asset.notes
    return entry


def build_httpx_asset_entry(asset: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"target": asset.target, "result-httpx": []}
    if asset.notes:
        entry["notes"] = asset.notes
    return entry


def append_unique_httpx_asset(collection: List[Dict[str, Any]], entry: Dict[str, Any]) -> Dict[str, Any]:
    target = str(entry.get("target", "")).strip().lower()
    for existing in collection:
        if str(existing.get("target", "")).strip().lower() == target:
            merge_asset_notes(existing, entry)
            return existing
    collection.append(entry)
    return entry


def merge_asset_notes(existing: Dict[str, Any], incoming: Dict[str, Any]) -> None:
    existing_note = str(existing.get("notes", "")).strip()
    incoming_note = str(incoming.get("notes", "")).strip()
    if not incoming_note or incoming_note == existing_note:
        return
    if not existing_note:
        existing["notes"] = incoming_note
        return
    parts = [part.strip() for part in existing_note.split(";") if part.strip()]
    if incoming_note not in parts:
        parts.append(incoming_note)
        existing["notes"] = "; ".join(parts)


def build_unresolved_asset_entry(asset: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "target": asset.target,
        "target-type": asset.target_type,
        "reason": "dns-not-resolved",
        "result-httpx": [{"status": "not-run", "reason": "target-ip-unresolved"}],
    }
    if asset.notes:
        entry["notes"] = asset.notes
    return entry


def build_unmapped_asset_entry(asset: Any, reason: str) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "target": asset.target,
        "target-type": asset.target_type,
        "reason": reason,
        "result-httpx": [{"status": "not-run", "reason": reason}],
    }
    if asset.notes:
        entry["notes"] = asset.notes
    if getattr(asset, "target_ip", None):
        entry["target-ip"] = asset.target_ip
    return entry


def apply_http_status_filter(report: Dict[str, Any], allowed: Optional[List[int]], include_urls: bool = False, urls_only: bool = False) -> int:
    """Mark host entries whose HTTP status falls outside the user's
    filter. Discovery facts are never deleted here: the diagnostic
    report keeps every discovered host with its HTTP result, and the
    dashboard import (export-level filter) skips marked entries."""
    if allowed is None:
        return 0
    allowed_set = set(allowed)
    marked = 0
    for group in report.get("ips", []):
        if not isinstance(group, dict):
            continue
        if not urls_only:
            for key in ("domains", "subdomains"):
                for entry in group.get(key, []):
                    status = httpx_status_code(entry)
                    if status is None:
                        # No confirmed status: the entry keeps its
                        # discovery fact and is not marked.
                        continue
                    if status not in allowed_set and not entry.get("status-filtered"):
                        entry["status-filtered"] = True
                        marked += 1
    return marked


def collect_known_hosts(report: Dict[str, Any]) -> set[str]:
    """Every host the report already knows: group members and
    unresolved assets. Used to skip already-discovered values."""
    known: set[str] = set()
    for group in report.get("ips", []):
        if not isinstance(group, dict):
            continue
        for key in ("domains", "subdomains"):
            for entry in group.get(key, []):
                if isinstance(entry, dict):
                    host = extract_asset_host(str(entry.get("target", "")))
                    if host:
                        known.add(host.lower())
    for item in report.get("unresolved-assets", []):
        if isinstance(item, dict):
            host = extract_asset_host(str(item.get("target", "")))
            if host:
                known.add(host.lower())
    return known


def apply_httpx_single_result(report: Dict[str, Any], target: str, payload: Any) -> None:
    if payload is None:
        # Task crashed before producing output: never mask this as
        # "no HTTP response".
        final_records: List[Dict[str, Any]] = [{"status": "error", "reason": "httpx-task-crashed"}]
        observed_ips: List[str] = []
        httpx_error: Optional[Dict[str, Any]] = {"reason": "httpx-task-crashed"}
    else:
        records = payload.get("records", []) if isinstance(payload, dict) else []
        observed_ips = payload.get("observed-ips", []) if isinstance(payload, dict) else []
        httpx_error = payload.get("error") if isinstance(payload, dict) else None
        if records:
            final_records = records
        elif httpx_error:
            final_records = [{
                "status": "error",
                "exit-code": httpx_error.get("exit-code"),
                "stderr-tail": httpx_error.get("stderr-tail", ""),
            }]
        else:
            final_records = [{"status": "no-http-response"}]
    for asset in iter_httpx_assets(report):
        if asset.get("target") == target:
            asset["result-httpx"] = final_records
            asset["availability-status"] = httpx_availability_status(final_records)
            if observed_ips:
                asset["observed-ips"] = list(observed_ips)
            if httpx_error:
                asset["httpx-error"] = httpx_error


def apply_cdncheck_single_result(report: Dict[str, Any], cdn_map: Dict[str, List[Dict[str, Any]]], ip_value: str, records: Any) -> None:
    actual_records = list(records) if records else []
    if records is None:
        final_records: List[Dict[str, Any]] = [{"status": "error", "reason": "cdncheck-task-crashed"}]
    elif actual_records:
        final_records = actual_records
    else:
        final_records = [empty_cdncheck_record()]
    cdn_map[ip_value] = actual_records if records is not None else [{"status": "error", "reason": "cdncheck-task-crashed"}]
    for group in report.get("ips", []):
        if isinstance(group, dict) and group.get("ip") == ip_value:
            group["result-cdncheck"] = final_records
            break


def apply_ports_single_result(report: Dict[str, Any], ip_value: str, records: Any) -> None:
    if records is None:
        final_records = [{"status": "error", "reason": "port-scan-task-crashed"}]
    elif records:
        final_records = list(records)
    else:
        final_records = [{"status": "no-open-or-filtered-ports-detected"}]
    for group in report.get("ips", []):
        if isinstance(group, dict) and group.get("ip") == ip_value:
            group["result-ports"] = final_records
            break


def initialize_port_scan_notes(report: Dict[str, Any], cdn_map: Dict[str, List[Dict[str, Any]]], attempted_ips: List[str]) -> None:
    attempted_set = set(attempted_ips)
    for group in report.get("ips", []):
        if not isinstance(group, dict):
            continue
        ip_value = str(group.get("ip", "")).strip()
        if not ip_value or ip_value in attempted_set:
            continue
        reason = port_scan_skip_reason(group, cdn_map.get(ip_value, [])) or "not-eligible-for-port-scan"
        group["result-ports"] = [{"status": "not-scanned", "reason": reason}]


def update_runtime_summary(report: Dict[str, Any], cdn_map: Dict[str, List[Dict[str, Any]]], run_port_ips: List[str], httpx_targets: List[str]) -> None:
    summary = report.setdefault("summary", {})
    summary["cdncheck-matched-ip-groups"] = sum(1 for records in cdn_map.values() if has_cdn_detection(records))
    summary["ports-stage-ran-for-ip-groups"] = len(run_port_ips)
    summary["httpx-stage-ran-for-targets"] = len(httpx_targets)
    summary["ip-groups-skipped-by-cdn"] = sum(1 for records in cdn_map.values() if should_skip_ports_for_cdn(records))
    # Separated from the CDN bucket: a group whose cdncheck run
    # failed/missing is a fail-closed skip, not a CDN detection.
    summary["ip-groups-skipped-by-cdncheck-unavailable"] = sum(
        1 for group in report.get("ips", [])
        if isinstance(group, dict)
        and port_scan_skip_reason(group, cdn_map.get(str(group.get("ip", "")), [])) == "cdncheck-unavailable"
    )


def finalize_report_summary(report: Dict[str, Any]) -> None:
    summary = report.setdefault("summary", {})
    summary["generated-at"] = dt.datetime.now().isoformat(timespec="seconds")
    summary["resolved-ip-groups-total"] = len([group for group in report.get("ips", []) if isinstance(group, dict) and group.get("ip")])
    summary["unresolved-assets-total"] = len([item for item in report.get("unresolved-assets", []) if isinstance(item, dict)])
    summary["unmapped-assets-total"] = len([item for item in report.get("unmapped-assets", []) if isinstance(item, dict)])


def port_scan_skip_reason(group: Dict[str, Any], cdn_records: List[Dict[str, Any]]) -> Optional[str]:
    """One technical eligibility decision for active port research of an IP.

    Known CDN/cloud/WAF infrastructure is never scanned. A failed
    cdncheck run surfaces as an error record and fails closed: unknown
    provider status is never treated as a clean miss. An empty record
    list is a completed check that found no providers, so the IP is
    eligible."""
    records = cdn_records if isinstance(cdn_records, list) else []
    cdn_reason = first_cdn_reason(records)
    if cdn_reason:
        return cdn_reason
    if any(record.get("status") == "error" for record in records if isinstance(record, dict)):
        return "cdncheck-unavailable"
    return None


def httpx_availability_status(records: List[Dict[str, Any]]) -> str:
    """Separate asset existence from HTTP service availability.

    A discovered host always stays an asset; this status answers a
    different question — did its HTTP service answer, and with what:
    available (2xx/3xx), unavailable (4xx/5xx), error, unverified.
    Diagnostic-only: the dashboard contract is untouched.
    """
    statuses: List[int] = []
    has_error = False
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        code = record.get("status-code")
        if isinstance(code, int):
            statuses.append(code)
            continue
        if str(record.get("status", "")).strip().lower() == "error":
            has_error = True
    if any(200 <= code <= 399 for code in statuses):
        return "available"
    if any(code >= 400 for code in statuses):
        return "unavailable"
    if has_error:
        return "error"
    return "unverified"
