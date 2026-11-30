"""Active stage component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import ipaddress
import secrets
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from recon_attack_surface_discovery.shared.models import RunConfig
from recon_attack_surface_discovery.shared.errors import PipelineError
from recon_attack_surface_discovery.shared.net import resolve_addresses


from typing import Protocol

from recon_attack_surface_discovery.shared.contracts import BlockFactory, BlockWriter

class ActiveStageOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _wildcard_dns_cache: Dict[str, Any]
    apply_http_status_filter: Callable[..., Any]
    apply_httpx_single_result: Callable[..., Any]
    collect_known_hosts: Callable[..., Any]
    collect_web_discovery_seeds: Callable[..., Any]
    count_wordlist_entries: Callable[..., Any]
    detect_wildcard_dns: Callable[..., Any]
    get_wildcard_dns_ips: Callable[..., Any]
    execute_parallel_stage: Callable[..., Any]
    format_command: Callable[..., Any]
    format_duration: Callable[..., Any]
    get_httpx_submit_delay: Callable[..., Any]
    merge_additional_assets_into_report: Callable[..., Any]
    run_command_with_live_progress: Callable[..., Any]
    run_dns_bruteforce_stage: Callable[..., Any]
    run_httpx_single: Callable[..., Any]
    run_web_candidate_standardization_stage: Callable[..., Any]
    run_web_discovery_supplement_stage: Callable[..., Any]
    unique_asset_records: Callable[..., Any]


def run_active_dns_discovery_stage(
    self: ActiveStageOperations,
    report: Dict[str, Any],
    target_domain: str,
    run_config: RunConfig,
    output_path: Any,
    tool_paths: Dict[str, str],
    discovery_sources: Dict[str, List[Dict[str, Any]]],
    *, LiveBlock: BlockFactory, get_httpx_workers: Any
) -> Dict[str, Any]:
    """Stage 3: optional Gobuster pass plus controlled processing of the
    new permitted entry points it reveals (DNS, HTTP validation, and a
    bounded web-discovery supplement within the remaining budget)."""
    stats: Dict[str, Any] = {"enabled": True, "found": 0, "accepted": 0, "httpx-targets": []}
    gobuster_assets = self.run_dns_bruteforce_stage(
        target_domain, tool_paths["gobuster"], Path(str(run_config.dns_wordlist_path))
    )
    discovery_sources["dns-bruteforce"] = gobuster_assets
    stats["found"] = len(gobuster_assets)
    if not gobuster_assets:
        return stats

    known_hosts = self.collect_known_hosts(report)
    new_raw = [
        item for item in self.unique_asset_records(gobuster_assets)
        if str(item.get("value", "")).strip().lower() not in known_hosts
    ]
    stats["new"] = len(new_raw)
    if not new_raw:
        return stats

    accepted = self.merge_additional_assets_into_report(report, new_raw, run_config, target_domain, source_label="DNS bruteforce")
    stats["accepted"] = accepted["accepted"]
    stats["unresolved"] = accepted["unresolved"]
    report.setdefault("summary", {})["discovered-assets-after-deduplication"] = report.get("summary", {}).get("discovered-assets-after-deduplication", 0) + accepted["accepted"]

    if accepted["new_targets"]:
        new_targets = accepted["new_targets"]
        stats["httpx-targets"] = list(new_targets)
        httpx_block = LiveBlock("PIPELINE 3/6 · ACTIVE DNS DISCOVERY / entry validation", [
            f"targets     : {len(new_targets)}",
            f"workers     : {get_httpx_workers()}",
        ])
        httpx_block.open()
        httpx_stats = self.execute_parallel_stage(
            items=new_targets, worker_count=get_httpx_workers(),
            task_func=lambda target: self.run_httpx_single(target, tool_paths["httpx"]),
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

        # Controlled supplement: new permitted web entry points are
        # processed with the session budget left over from stage 2.
        supplement_seeds = self.collect_web_discovery_seeds(
            report, target_domain, host_filter=set(new_targets),
            seed_status_codes=run_config.seed_status_codes,
        )
        if supplement_seeds:
            supplement_result = self.run_web_discovery_supplement_stage(report, target_domain, run_config, output_path, supplement_seeds)
            supplement_candidate_stats = self.run_web_candidate_standardization_stage(
                report, supplement_result, run_config, output_path, tool_paths["httpx"], target_domain,
                pass_label="active-dns-supplement",
            )
            stats["web-supplement"] = {
                "seeds": len(supplement_seeds),
                "candidates": supplement_candidate_stats.get("candidates", 0),
                "accepted": supplement_candidate_stats.get("accepted", 0),
                "unresolved": supplement_candidate_stats.get("unresolved", 0),
            }
            stats["accepted"] += supplement_candidate_stats.get("accepted", 0)
    return stats


def run_dns_bruteforce_stage(self: ActiveStageOperations, target_domain: str, gobuster_path: str, wordlist: Path, *, LiveBlock: BlockFactory, print_block: BlockWriter) -> List[Dict[str, Any]]:
    entries = self.count_wordlist_entries(wordlist)
    delay_ms = 250
    # The per-run cache: detect_wildcard_dns already ran (and cached its
    # probes) during standardization — running the raw detection again
    # would spend three more unbounded DNS round-trips per run.
    wildcard_ips = self.get_wildcard_dns_ips(target_domain)
    if wildcard_ips:
        print_block(
            "PIPELINE 3/6 · ACTIVE DNS DISCOVERY / Gobuster",
            [
                f"domain    : {target_domain}",
                f"wordlist  : {wordlist}",
                f"entries   : {entries}",
                "status    : skipped",
                "reason    : wildcard DNS detected",
                f"wildcard  : {', '.join(wildcard_ips)}",
                "continue  : passive OSINT and remaining stages",
            ],
        )
        return []

    command = [
        gobuster_path, "dns",
        "-d", target_domain,
        "-w", str(wordlist),
        "-t", "1",
        "--delay", f"{delay_ms}ms",
        "--timeout", "3s",
        "--no-error",
        "--no-color",
    ]
    estimated_seconds = int(entries * delay_ms / 1000) if entries else 0
    timeout = max(7200, int(entries * 0.6) + 600)
    block = LiveBlock(
        "PIPELINE 3/6 · ACTIVE DNS DISCOVERY / Gobuster",
        [
            f"domain    : {target_domain}",
            f"wordlist  : {wordlist}",
            f"entries   : {entries}",
            "workers   : 1",
            f"delay     : {delay_ms}ms between DNS requests",
            f"minimum   : ~{self.format_duration(estimated_seconds)}",
            f"command   : {self.format_command(command)}",
        ],
    )
    block.open()
    started = time.monotonic()
    try:
        completed = self.run_command_with_live_progress(
            command=command,
            cwd=None,
            timeout=timeout,
            live_block=block,
            label="Gobuster DNS",
        )
    except PipelineError as exc:
        # A timed-out gobuster must not kill the run: report the skip and
        # continue with the remaining stages (no pipeline-wide stop on a
        # single tool failure).
        block.close(["status    : skipped", f"reason    : {exc}", "continue  : remaining stages"], keep_last_progress=False)
        return []
    except Exception:
        block.close(["status    : failed"], keep_last_progress=False)
        raise

    assets: List[Dict[str, Any]] = []
    combined_output = "\n".join(part for part in (completed.stdout or "", completed.stderr or "") if part)
    # Explicit parentheses: `A or B and C` used to parse as
    # `A or (B and C)`, so the first wildcard signal ignored the exit
    # code and the second required a marker Gobuster rarely prints.
    if (
        # Gobuster v3 prints exactly this marker on a wildcard zone.
        "Wildcard DNS found" in combined_output
        or "returned the same IP for every domain" in combined_output
        or ("--wildcard" in combined_output and completed.returncode != 0)
    ):
        match = re.search(r"IP address\(es\) returned:\s*([^\n]+)", combined_output)
        wildcard = match.group(1).strip() if match else "detected by Gobuster"
        block.close([
            "status    : skipped",
            "reason    : wildcard DNS detected",
            f"wildcard  : {wildcard}",
            "continue  : passive OSINT and remaining stages",
        ], keep_last_progress=False)
        return []
    for line in combined_output.splitlines():
        # Gobuster DNS findings are exactly `Found: <host>` lines; the
        # old optional-prefix regex matched any domain-like token
        # anywhere (error lines included) and minted fake assets.
        match = re.match(r"\s*Found:\s*(\S+)\s*$", line)
        if not match:
            continue
        host = match.group(1).lower().rstrip(".")
        if host.endswith("." + target_domain):
            assets.append({"value": host, "type": "subdomain", "notes": "DNS bruteforce"})
    assets = self.unique_asset_records(assets)
    elapsed = int(time.monotonic() - started)
    final_lines = [
        f"status    : {'completed' if completed.returncode == 0 else 'completed with warnings'}",
        f"processed : {entries}",
        f"found     : {len(assets)}",
        f"elapsed   : {self.format_duration(elapsed)}",
    ]
    if completed.returncode != 0:
        final_lines.append(f"exit-code : {completed.returncode}")
    block.close(final_lines)
    return assets


def detect_wildcard_dns(target_domain: str, probes: int = 3) -> List[str]:
    """Return wildcard DNS addresses when random labels resolve.

    Two detection modes handle both classic wildcard zones and cloud
    DNS pools that rotate their answers per query:
    1. every probe resolves and the answers share at least one address;
    2. every probe resolves and all answers fall inside one small
       subnet (IPv4 /24, IPv6 /64) — the same delegated wildcard pool.
    A single probe class is never a wildcard: a label that simply does
    not exist must fail resolution, which returns no addresses at all.
    """
    resolved_sets: List[set[str]] = []
    for _ in range(max(2, probes)):
        label = f"recon-attack-surface-discovery-{secrets.token_hex(8)}.{target_domain}"
        # Bounded lookup: a black-holed resolver must not stall the
        # stage. A timeout degrades to "no addresses", which the logic
        # below already treats as "not a wildcard".
        addresses = {item for item in resolve_addresses(label)}
        if not addresses:
            return []
        resolved_sets.append(addresses)

    common = set.intersection(*resolved_sets) if resolved_sets else set()
    if common:
        return sorted(common)
    # Rotating pool: every probe answered, and all answers share one
    # small subnet even though no single address repeats.
    all_addresses = set.union(*resolved_sets)
    if _answers_in_one_small_subnet(all_addresses):
        return sorted(all_addresses)
    return []


def _answers_in_one_small_subnet(addresses: set[str]) -> bool:
    """True when every address belongs to one IPv4 /24 (or IPv6 /64)."""
    if not addresses:
        return False
    networks: set[Any] = set()
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        prefix = 64 if address.version == 6 else 24
        networks.add(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
    return len(networks) == 1


def get_wildcard_dns_ips(self: ActiveStageOperations, target_domain: Optional[str]) -> List[str]:
    """Detect wildcard DNS once per run; results are cached on the instance."""
    if not target_domain:
        return []
    if self._wildcard_dns_cache.get("domain") != target_domain:
        self._wildcard_dns_cache = {
            "domain": target_domain,
            "ips": self.detect_wildcard_dns(target_domain),
        }
    return list(self._wildcard_dns_cache["ips"])


