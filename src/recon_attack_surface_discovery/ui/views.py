"""Views component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

from recon_attack_surface_discovery.shared.models import RunConfig


from recon_attack_surface_discovery.shared.contracts import BlockWriter

def print_pipeline_architecture(run_config: RunConfig, *, print_block: BlockWriter) -> None:
    print_block("RECON-ATTACK-SURFACE-DISCOVERY", [
        "Target Domain",
        "  -> 1/6 Passive Discovery: theHarvester + Certificate Transparency",
        "  -> 2/6 Web Discovery (entry validation + crawl; two independent depths)",
        "  -> 3/6 Active DNS Discovery: optional Gobuster + bounded supplement",
        "  -> 4/6 Merge, normalization, DNS resolution, relation graph",
        "  -> 5/6 CDN/cloud/WAF detection, port scan of eligible IPs",
        "  -> 6/6 Final Recon JSON for Pentester Dashboard",
    ])


def print_configuration_summary(target_domain: str, run_config: RunConfig, *, print_block: BlockWriter) -> None:
    print_block("RECON-ATTACK-SURFACE-DISCOVERY CONFIGURATION", [
        f"target              : {target_domain}",
        "passive OSINT       : theHarvester + Certificate Transparency",
        f"DNS bruteforce      : {run_config.dns_bruteforce_profile}",
        f"wordlist            : {run_config.dns_wordlist_path or 'n/a'}",
        f"HTTP status filter  : {run_config.status_filter_display}",
        f"port scan           : {run_config.ports_display}",
        f"port state filter   : {run_config.port_states}",
    ])


def format_standardization_progress(done: int, total: int, linked_to_ip: int, unresolved_assets: int) -> str:
    total = max(total, 1)
    width = 24
    filled = min(width, int((done / total) * width))
    bar = "#" * filled + "-" * (width - filled)
    return f"[{bar}] {done}/{total} done | linked {linked_to_ip} | unresolved {unresolved_assets}"


def format_parallel_stage_progress(done: int, total: int, failed: int, active_count: int) -> str:
    total = max(total, 1)
    width = 24
    filled = min(width, int((done / total) * width))
    bar = "#" * filled + "-" * (width - filled)
    ok_count = max(done - failed, 0)
    return f"[{bar}] {done}/{total} done | ok {ok_count} | err {failed} | active {active_count}"


def format_indeterminate_progress(label: str, elapsed: float, done: bool = False) -> str:
    width = 24
    if done:
        bar = "#" * width
        status = "done"
    else:
        cycle = width * 2
        pos = int(elapsed * 4) % cycle
        filled = pos if pos <= width else cycle - pos
        bar = "#" * filled + "-" * (width - filled)
        status = "running"
    return f"[{bar}] {label} | {status} | elapsed {int(elapsed)}s"


