"""Reporting services.

Report persistence with contract limits, atomic JSON writes, tool error
records, asset provenance ledger and web-observation export sections.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryResult


from recon_attack_surface_discovery.services.enrichment import stderr_tail
from recon_attack_surface_discovery.services.graph import build_recon_import_payload, serialize_ip_group, serialize_unmapped_asset, serialize_unresolved_asset

def persist_report(report: Optional[Dict[str, Any]], output_path: Any, *,
                   enforce_limits: bool = True, url_report: Optional[Dict[str, Any]] = None,
                   canonical: bool = False) -> None:
    """Write the diagnostic report and the dashboard import payload.

    ``enforce_limits=False`` turns checkpoint writes (after every parallel
    result) into size-unbounded snapshots: intermediate states may exceed
    the dashboard limits legitimately, and a ValueError there used to kill
    the whole run mid-stage. Contract limits are enforced on every final
    export (the default). The CLI final export uses the documented canonical
    three-key contract; legacy callers retain the historical extension."""
    if report is None:
        return

    diagnostic_payload = {
        "summary": report.get("summary", {}),
        "ips": [serialize_ip_group(group) for group in report.get("ips", []) if isinstance(group, dict)],
        "unresolved-assets": [serialize_unresolved_asset(item) for item in report.get("unresolved-assets", []) if isinstance(item, dict)],
        "unmapped-assets": [serialize_unmapped_asset(item) for item in report.get("unmapped-assets", []) if isinstance(item, dict)],
        "theharvester-url-observations": report.get("theharvester-url-observations", []),
        "web-observations": report.get("web-observations", {}),
        "asset-provenance": report.get("asset-provenance", []),
        "scope-admissions": report.get("scope-admissions", {}),
        "events": report.get("events", []),
    }
    diagnostic_path = output_path.with_name(f"{output_path.stem}_pipeline{output_path.suffix}")
    atomic_write_json(diagnostic_path, diagnostic_payload)

    import_payload = (build_recon_import_payload(report) if url_report is None
                      else build_recon_import_payload(report, url_report=url_report))
    if canonical:
        # All non-open states are already present in the IP-owned ports.
        # The supplied canonical import contract has no unresolvedPorts key.
        import_payload = {key: import_payload[key] for key in ("assets", "relations", "portBindings")}
        # Preserve the complete final JSON even if a historical dashboard
        # size limit is exceeded. Never silently leave an old checkpoint.
        atomic_write_json(output_path, import_payload)
    if enforce_limits:
        limits = {"assets": 2000, "relations": 5000, "portBindings": 10000, "unresolvedPorts": 5000}
        for field, limit in limits.items():
            if len(import_payload.get(field, [])) > limit:
                raise ValueError(f"Dashboard import limit: {field} exceeds {limit}; see {output_path if canonical else diagnostic_path}")
        for asset in import_payload["assets"]:
            if len(asset["value"]) > 2048 or len(asset.get("ports", [])) > 500:
                raise ValueError(f"Dashboard import limit exceeded for asset {asset['id']}; see {diagnostic_path}")
        if len(json.dumps(import_payload, ensure_ascii=False, indent=2).encode("utf-8")) > 50 * 1024 * 1024:
            raise ValueError(f"Dashboard import limit: 50 MiB; see {diagnostic_path}")
    if not canonical:
        atomic_write_json(output_path, import_payload)


def atomic_write_json(output_path: Path, payload: Dict[str, Any]) -> None:
    temp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    temp_path.replace(output_path)


def append_tool_error_record(
    records: List[Dict[str, Any]],
    completed: subprocess.CompletedProcess[str],
    *,
    partial: bool = False,
    stage: str = "",
) -> List[Dict[str, Any]]:
    """Attach explicit failure diagnostics to tool output.

    A failed tool run must never look like a successful 'no results' scan.
    The record is diagnostic-only: export filters ignore records without a
    port and cdncheck relation logic ignores records without a type.
    """
    record: Dict[str, Any] = {
        "status": "error",
        "exit-code": int(completed.returncode),
        "stderr-tail": stderr_tail(completed.stderr),
    }
    if partial:
        record["partial"] = True
    if stage:
        record["stage"] = stage
    return [*records, record]


def record_asset_provenance(
    report: Dict[str, Any],
    rows: List[Dict[str, Any]],
    seen: set,
    *,
    target: str,
    asset_type: str,
    detected_by: str,
    detection_method: str,
    source_url: Optional[str],
    page_depth: Optional[int],
    artifact_depth: Optional[int],
    confirmation_status: str,
    pass_label: str,
) -> None:
    """Register one structured provenance row for a discovered value.

    Repeated discoveries keep their independent sources with bounded
    deduplication: identical (target, method, source, status) triples
    collapse within the stage."""
    key = (str(target).strip().lower(), detection_method, source_url or "", confirmation_status, pass_label)
    if key in seen:
        return
    seen.add(key)
    rows.append({
        "target": target,
        "type": asset_type,
        "detected-by": detected_by,
        "detection-method": detection_method,
        "source-url": source_url,
        "page-depth": page_depth,
        "artifact-depth": artifact_depth,
        "confirmation-status": confirmation_status,
        "discovery-pass": pass_label,
    })


def flush_asset_provenance(report: Dict[str, Any], rows: List[Dict[str, Any]]) -> None:
    """Merge this stage's provenance rows into the report with bounded
    deduplication (per-target cap keeps the section finite)."""
    if not rows:
        return
    section = report.setdefault("asset-provenance", [])
    per_target: Dict[str, int] = {}
    existing_keys: set[Tuple[str, str, str, str]] = set()
    for row in section:
        if not isinstance(row, dict):
            continue
        key = str(row.get("target", "")).lower()
        per_target[key] = per_target.get(key, 0) + 1
        existing_keys.add((
            key,
            str(row.get("detected-by", "")),
            str(row.get("detection-method", "")),
            str(row.get("source-url") or ""),
        ))
    cap = 20
    overflow = 0
    for row in rows:
        key = str(row.get("target", "")).lower()
        row_key = (
            key,
            str(row.get("detected-by", "")),
            str(row.get("detection-method", "")),
            str(row.get("source-url") or ""),
        )
        if row_key in existing_keys:
            continue
        if per_target.get(key, 0) >= cap:
            overflow += 1
            continue
        section.append(row)
        existing_keys.add(row_key)
        per_target[key] = per_target.get(key, 0) + 1
    if overflow:
        summary = report.setdefault("summary", {})
        # Accumulate across passes: each web-candidate standardization
        # pass flushes its own provenance, and a second pass must not
        # erase the first pass's truncation count.
        previous = summary.get("asset-provenance-truncated-targets")
        if isinstance(previous, int) and not isinstance(previous, bool):
            summary["asset-provenance-truncated-targets"] = previous + overflow
        else:
            summary["asset-provenance-truncated-targets"] = overflow


def update_asset_provenance_status(report: Dict[str, Any], target: str, status: str) -> None:
    """After DNS resolution the pending provenance rows of one target
    receive their confirmation status."""
    lowered = str(target).strip().lower()
    for row in report.get("asset-provenance", []):
        if isinstance(row, dict) and str(row.get("target", "")).strip().lower() == lowered:
            if row.get("confirmation-status") == "pending-dns":
                row["confirmation-status"] = status


def merge_observed_ip_observations(report: Dict[str, Any], observations: Iterable[Any]) -> None:
    """Persist observed IPs as diagnostic records with typed provenance.

    Categories: 'actual HTTP peer' (real connection endpoint) and
    'IP observed in content' (address literal inside an artifact).
    Observed IPs are never converted into assets here and never become
    active research targets by themselves."""
    web_report = report.setdefault("web-observations", {})
    observed = web_report.setdefault("observed-ips", [])
    present = {str(item.get("value", "")).strip() for item in observed if isinstance(item, dict)}
    for observation in observations:
        record = observation.as_dict()
        value = str(record.get("value", "")).strip()
        if not value or value in present:
            continue
        present.add(value)
        record["provenance"] = observed_ip_provenance_label(observation)
        observed.append(record)


def observed_ip_provenance_label(observation: Any) -> str:
    method = str(getattr(observation, "discovery_method", "")).strip().lower()
    if method == "http-connection":
        return "http-peer"
    if "content" in method or method in ("inline-script", "js-content"):
        return "in-content"
    if method in ("osint", "theharvester"):
        return "osint"
    return method or "unclassified"


def write_web_observations(
    report: Dict[str, Any],
    result: WebDiscoveryResult,
) -> None:
    """Persist the (cumulative) observation catalog plus typed observed
    IPs. Observed IPs are diagnostic records — 'actual HTTP peer' /
    'IP observed in content' — and never become active targets here."""
    web_report = dict(result.serialized_observations)
    web_report["coverage-limits"] = result.coverage_limits
    web_report["errors"] = result.errors
    report["web-observations"] = web_report
    if result.observed_ips:
        merge_observed_ip_observations(report, result.observed_ips)
