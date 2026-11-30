"""CLI parsing: argument surface and RunConfig construction from flags.

The flag surface is frozen behavior: names, choices, help texts and the
non-interactive trigger semantics (any configuration flag implies a
non-interactive run) must not change.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

from recon_attack_surface_discovery.shared.models import DEFAULT_PORTS, RunConfig
from recon_attack_surface_discovery.shared.errors import InputValidationError

if TYPE_CHECKING:  # pragma: no cover - import cycle guard for type checkers
    from recon_attack_surface_discovery.services.input_service import InputService


def parse_cli_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="recon-attack-surface-discovery",
        description=(
            "Discover domain infrastructure and export Pentester Dashboard Recon JSON. "
            "Run with only TARGET for visual interactive configuration, or add any "
            "configuration flag for a non-interactive automation-friendly run."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modes:\n"
            "  TARGET only                 interactive configuration\n"
            "  TARGET [flags]              non-interactive configuration\n"
            "\nExamples:\n"
            "  recon-attack-surface-discovery example.com\n"
            "  recon-attack-surface-discovery example.com --defaults\n"
            "  recon-attack-surface-discovery example.com --dns small --ports 80,443,8080"
        ),
    )
    parser.add_argument("target", nargs="?", help="Target domain, for example example.com")
    parser.add_argument(
        "--defaults", action="store_true",
        help="Use the baseline profile without prompts (recommended for CI/cron/scripts).",
    )
    parser.add_argument(
        "--dns", dest="dns_profile", choices=["disabled", "small", "medium", "large", "custom"],
        help="Optional active DNS discovery profile; 'custom' requires --wordlist.",
    )
    parser.add_argument(
        "--wordlist",
        help="Project-specific DNS labels for --dns custom (one label per line).",
    )
    parser.add_argument(
        "--http-status",
        help="HTTP result filter: all, exact codes (200,403), or classes (2xx,3xx).",
    )
    parser.add_argument(
        "--ports",
        help="TCP ports checked by Nmap: 'default' or comma-separated values such as 80,443,8080.",
    )
    parser.add_argument(
        "--full-scan", action="store_true",
        help="Scan the full TCP range 1-65535 instead of the selected/default port profile.",
    )
    parser.add_argument("--port-states", choices=["open", "filtered", "open-filtered", "all"], default=None, help="Filter exported port states (default: open); does not change scan scope.")
    parser.add_argument(
        "--no-web-discovery", action="store_true",
        help="Disable the web asset discovery stage (default: enabled).",
    )
    parser.add_argument(
        "--web-page-depth",
        help="Web page navigation depth: 0-50 or 'unlimited' (default: 5).",
    )
    parser.add_argument(
        "--web-artifact-depth",
        help="Web artifact dependency depth: 0-50 or 'unlimited' (default: 1).",
    )
    parser.add_argument(
        "--seed-status",
        help="Web crawl seed filter: standard (2xx/3xx, default), all (100-599), exact codes (200,403) or classes (2xx,3xx).",
    )
    parser.add_argument(
        "--allow-wildcard-candidates", action="store_true",
        help="Keep wildcard-DNS-resolved discovery candidates as probeable assets (default: they are demoted to unresolved observations).",
    )
    return parser.parse_args(argv)


def cli_config_requested(args: argparse.Namespace) -> bool:
    return bool(
        args.defaults or args.dns_profile is not None or args.wordlist is not None
        or args.http_status is not None or args.ports is not None or args.full_scan or args.port_states is not None
        or args.no_web_discovery or args.web_page_depth is not None or args.web_artifact_depth is not None
        or args.seed_status is not None or args.allow_wildcard_candidates
    )


def run_config_from_cli(args: argparse.Namespace, input_service: "InputService") -> RunConfig:
    dns_profile = args.dns_profile or ("custom" if args.wordlist else "disabled")
    dns_wordlist: Optional[str] = None
    if dns_profile == "custom":
        if not args.wordlist:
            raise InputValidationError("--dns custom requires --wordlist PATH")
        wordlist = Path(args.wordlist).expanduser().resolve()
        input_service.validate_custom_wordlist(wordlist)
        dns_wordlist = str(wordlist)
    elif args.wordlist:
        raise InputValidationError("--wordlist can only be used with --dns custom")

    status_codes = parse_http_status_cli(args.http_status or "all")
    seed_status_codes = parse_seed_status_cli(args.seed_status) if args.seed_status is not None else None
    web_page_depth = input_service.parse_web_depth_cli(args.web_page_depth, default=5, flag="--web-page-depth")
    web_artifact_depth = input_service.parse_web_depth_cli(args.web_artifact_depth, default=1, flag="--web-artifact-depth")
    if args.full_scan:
        ports: List[int] = []
        full_scan = True
    else:
        port_spec = (args.ports or "default").strip().lower()
        if port_spec in {"default", "defaults"}:
            ports = list(DEFAULT_PORTS)
        elif port_spec in {"full", "all", "1-65535"}:
            ports = []
            full_scan = True
            return RunConfig(
                ports=ports, full_scan=full_scan, dns_bruteforce_profile=dns_profile, dns_wordlist_path=dns_wordlist,
                status_codes=status_codes, port_states=args.port_states or "open",
                web_discovery=not args.no_web_discovery, web_page_depth=web_page_depth, web_artifact_depth=web_artifact_depth,
                seed_status_codes=seed_status_codes,
                allow_wildcard_candidates=args.allow_wildcard_candidates,
            )
        else:
            ports = input_service.parse_ports_input(port_spec)
        full_scan = False

    return RunConfig(
        ports=ports,
        full_scan=full_scan,
        dns_bruteforce_profile=dns_profile,
        dns_wordlist_path=dns_wordlist,
        status_codes=status_codes,
        port_states=args.port_states or "open",
        web_discovery=not args.no_web_discovery,
        web_page_depth=web_page_depth,
        web_artifact_depth=web_artifact_depth,
        seed_status_codes=seed_status_codes,
        allow_wildcard_candidates=args.allow_wildcard_candidates,
    )


def parse_http_status_cli(raw: str) -> Optional[List[int]]:
    value = raw.strip().lower()
    if value in {"", "all", "any"}:
        return None
    tokens = [token for token in re.split(r"[\s,]+", value) if token]
    if not tokens:
        return None
    codes: set[int] = set()
    for token in tokens:
        if re.fullmatch(r"[1-5]xx", token):
            start = int(token[0]) * 100
            codes.update(range(start, start + 100))
            continue
        if token.isdigit() and 100 <= int(token) <= 599:
            codes.add(int(token))
            continue
        raise InputValidationError(f"Invalid --http-status value: {token}")
    return sorted(codes)


def parse_seed_status_cli(raw: str) -> Optional[List[int]]:
    """Web-crawl seed admission codes (a permission, distinct from the
    export-level --http-status filter). ``standard`` keeps the default
    2xx/3xx admission (None); ``all`` admits every valid HTTP status;
    exact codes and classes are also accepted."""
    value = raw.strip().lower()
    if value in {"", "standard", "default", "defaults"}:
        return None
    if value in {"all", "any"}:
        return list(range(100, 600))
    tokens = [token for token in re.split(r"[\s,]+", value) if token]
    if not tokens:
        return None
    codes: set[int] = set()
    for token in tokens:
        if re.fullmatch(r"[1-5]xx", token):
            start = int(token[0]) * 100
            codes.update(range(start, start + 100))
            continue
        if token.isdigit() and 100 <= int(token) <= 599:
            codes.add(int(token))
            continue
        raise InputValidationError(f"Invalid --seed-status value: {token}")
    return sorted(codes)
