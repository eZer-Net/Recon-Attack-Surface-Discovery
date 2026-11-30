#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from recon_attack_surface_discovery.services.tool_service import ToolService  # noqa: E402
from recon_attack_surface_discovery.shared import PipelineError


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="Prepare optional DNS discovery dependencies too.")
    parser.add_argument("--check-only", action="store_true", help="Check all tools without installing.")
    args = parser.parse_args()
    service = ToolService()
    from recon_attack_surface_discovery.shared import RunConfig, DEFAULT_PORTS
    config = RunConfig(DEFAULT_PORTS, dns_bruteforce_profile="small") if args.all else None
    if args.check_only:
        from recon_attack_surface_discovery.shared import SECLISTS_DIR
        config = RunConfig(DEFAULT_PORTS, dns_bruteforce_profile="small")
        valid = True
        for name in service.selected_tool_names(config):
            path = service.resolve_tool(name)
            print(f"{name}: {path} | {service.probe_tool(name, path)[1]}" if path else f"{name}: MISSING OR FAILED | {service.tool_failure_detail(name)}")
            valid &= bool(path)
        for count in (5000, 20000, 110000):
            file = SECLISTS_DIR / "Discovery/DNS" / f"subdomains-top1million-{count}.txt"
            ready = file.is_file() and file.stat().st_size > 0
            print(f"SecLists {count}: {'READY' if ready else 'MISSING'}")
            valid &= ready
        return 0 if valid else 2
    tool_paths = service.ensure_required_tools_installed(config)
    if args.all:
        for profile in ("small", "medium", "large"):
            service.ensure_dns_wordlist(RunConfig(DEFAULT_PORTS, dns_bruteforce_profile=profile))
    print(json.dumps(tool_paths, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PipelineError, OSError) as exc:
        print(f"[recon-attack-surface-discovery] ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
