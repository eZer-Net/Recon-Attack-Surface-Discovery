"""Enrichment stage component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List

from recon_attack_surface_discovery.shared.models import RunConfig


from typing import Protocol

class EnrichmentStageOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _emit: Callable[..., Any]
    append_tool_error_record: Callable[..., Any]
    concise_cdncheck_records: Callable[..., Any]
    concise_httpx_records: Callable[..., Any]
    concise_nmap_ports: Callable[..., Any]
    httpx_observed_ips: Callable[..., Any]
    is_ipv6_target: Callable[..., Any]
    merge_nmap_discovery_and_services: Callable[..., Any]
    parse_jsonl: Callable[..., Any]
    parse_nmap_xml: Callable[..., Any]
    run_nmap_full_scan: Callable[..., Any]
    stderr_tail: Callable[..., Any]


def run_cdncheck_single(self: EnrichmentStageOperations, host: str, cdncheck_path: str, *, run_command: Any) -> List[Dict[str, Any]]:
    args = [cdncheck_path, "-i", host, "-j", "-resp", "-silent"]
    completed = run_command(args, label=f"cdncheck {host}", timeout=300, check=False, show_spinner=False)
    parsed = self.parse_jsonl(completed.stdout)
    records = self.concise_cdncheck_records(parsed)
    if completed.returncode == 0 and completed.stdout.strip() and not parsed:
        return [{"status": "error", "reason": "cdncheck-invalid-output"}]
    if completed.returncode != 0:
        records = self.append_tool_error_record(records, completed, partial=bool(records))
        self._emit("tool-error", tool="cdncheck", host=host, exit_code=completed.returncode)
    return records


def run_httpx_single(self: EnrichmentStageOperations, target: str, httpx_path: str, *, run_command: Any) -> Dict[str, Any]:
    args = [
        httpx_path,
        "-u",
        target,
        "-json",
        "-probe",
        "-status-code",
        "-ip",
        "-location",
        "-fr",
        "-include-chain",
        "-silent",
    ]
    completed = run_command(args, label=f"httpx {target}", timeout=900, check=False, show_spinner=False)
    parsed = self.parse_jsonl(completed.stdout)
    payload: Dict[str, Any] = {
        "records": self.concise_httpx_records(parsed),
        "observed-ips": self.httpx_observed_ips(parsed),
    }
    if completed.returncode != 0:
        self._emit("tool-error", tool="httpx", host=target, exit_code=completed.returncode)
        payload["error"] = {
            "exit-code": int(completed.returncode),
            "stderr-tail": self.stderr_tail(completed.stderr),
        }
    return payload


def run_nmap_single(self: EnrichmentStageOperations, host: str, nmap_path: str, run_config: RunConfig, *, run_command: Any) -> List[Dict[str, Any]]:
    if run_config.full_scan:
        return self.run_nmap_full_scan(host, nmap_path)

    args = [nmap_path]
    if self.is_ipv6_target(host):
        args.append("-6")
    args.extend([
        "-Pn", "-n", "-sV", "-T4", "--max-retries", "2",
        "--host-timeout", "10m", "-p", run_config.ports_csv, "-oX", "-", host,
    ])
    completed = run_command(args, label=f"nmap {host}", timeout=660, check=False, show_spinner=False)
    records = self.concise_nmap_ports(
        self.parse_nmap_xml(
            completed.stdout,
            include_closed=True,
            expand_extraports=True,
            requested_ports=set(run_config.ports),
        )
    )
    if completed.returncode != 0:
        records = self.append_tool_error_record(records, completed, partial=bool(records))
    return records


def run_nmap_full_scan(self: EnrichmentStageOperations, host: str, nmap_path: str, *, run_command: Any) -> List[Dict[str, Any]]:
    discovery_args = [nmap_path]
    if self.is_ipv6_target(host):
        discovery_args.append("-6")
    discovery_args.extend([
        "-Pn", "-n", "-p-", "-T4", "--min-rate", "1000",
        "--max-retries", "2", "--host-timeout", "15m", "-oX", "-", host,
    ])
    discovery = run_command(
        discovery_args, label=f"nmap full discovery {host}", timeout=960,
        check=False, show_spinner=False,
    )
    discovered = self.concise_nmap_ports(
        self.parse_nmap_xml(discovery.stdout, include_closed=True, expand_extraports=False)
    )
    if discovery.returncode != 0:
        self._emit("tool-error", tool="nmap", host=host, exit_code=discovery.returncode, phase="discovery")
        return self.append_tool_error_record(discovered, discovery, partial=bool(discovered))
    open_ports = sorted({
        int(record["port"]) for record in discovered
        if isinstance(record, dict) and isinstance(record.get("port"), int)
        and str(record.get("status", "")).lower() == "open"
    })
    if not open_ports:
        return discovered

    service_args = [nmap_path]
    if self.is_ipv6_target(host):
        service_args.append("-6")
    service_args.extend([
        "-Pn", "-n", "-sV", "-T4", "--max-retries", "2",
        "--host-timeout", "5m", "-p", ",".join(str(port) for port in open_ports),
        "-oX", "-", host,
    ])
    try:
        service_scan = run_command(
            service_args, label=f"nmap service detection {host}", timeout=360,
            check=False, show_spinner=False,
        )
        enriched = self.concise_nmap_ports(
            self.parse_nmap_xml(service_scan.stdout, include_closed=False, expand_extraports=False)
        )
        merged = self.merge_nmap_discovery_and_services(discovered, enriched)
        if service_scan.returncode != 0:
            merged = self.append_tool_error_record(merged, service_scan, partial=True, stage="service-detection")
            self._emit("tool-error", tool="nmap", host=host, exit_code=service_scan.returncode, phase="service-detection")
        return merged
    except Exception:
        return discovered


