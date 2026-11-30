"""Configuration: tool catalog, platform constants and environment knobs.

Every external-system value that is not a per-run user decision lives
here: which binaries exist, where they come from, how many parallel
workers the environment allows.
"""
from __future__ import annotations

import os

from recon_attack_surface_discovery.shared.errors import InputValidationError

THEHARVESTER_REPO_URL = "https://github.com/laramies/theHarvester.git"
USER_AGENT = "recon-attack-surface-discovery-ip-centric/2.0"

TOOL_SPECS = {
    "gobuster": {
        "repo": "OJ/gobuster",
        "go_install": "github.com/OJ/gobuster/v3@latest",
        "binary": "gobuster",
    },
    "httpx": {
        "repo": "projectdiscovery/httpx",
        "go_install": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "binary": "httpx",
    },
    "cdncheck": {
        "repo": "projectdiscovery/cdncheck",
        "go_install": "github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest",
        "binary": "cdncheck",
    },
}

APT_FALLBACK_PACKAGES = [
    "ca-certificates",
    "curl",
    "tar",
    "unzip",
    "git",
    "golang-go",
    "libpcap-dev",
    "nmap",
]

# Port states surfaced to the user; nmap raw states are normalized to
# open/filtered/closed/unknown before display.
VISIBLE_PORT_STATES = {"open", "filtered", "open|filtered", "unfiltered", "closed|filtered", "unknown"}
HTTPX_TRIGGER_STATES = {"open", "open|filtered", "unfiltered"}
HTTPX_TRIGGER_PORTS = {80, 81, 88, 443, 444, 591, 593, 7001, 7443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9043, 9080, 9090, 9443}
HTTPX_SERVICE_HINTS = ("http", "https", "nginx", "apache", "iis", "caddy", "traefik", "envoy", "haproxy")


def get_worker_value(env_name: str, default: int) -> int:
    raw = os.environ.get(env_name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise InputValidationError(f"{env_name} must be integer, got: {raw}") from exc
    if value <= 0:
        raise InputValidationError(f"{env_name} must be > 0")
    # Upper clamp: a thread pool of hundreds of thousands of threads is
    # never useful and only risks a machine-wide stall.
    return min(value, 128)


def get_httpx_workers() -> int:
    return get_worker_value("RECON_ATTACK_SURFACE_DISCOVERY_HTTPX_WORKERS", default=max(4, min(16, (os.cpu_count() or 4) * 2)))


def get_cdncheck_workers() -> int:
    return get_worker_value("RECON_ATTACK_SURFACE_DISCOVERY_CDNCHECK_WORKERS", default=max(4, min(12, os.cpu_count() or 4)))


def get_ports_workers() -> int:
    return get_worker_value("RECON_ATTACK_SURFACE_DISCOVERY_PORTS_WORKERS", default=max(2, min(4, os.cpu_count() or 4)))


def get_dns_workers() -> int:
    """Parallel DNS resolver threads for the standardization stage.

    System getaddrinfo runs sequentially per call and has no timeout, so
    large OSINT/CT candidate lists resolve serially without this. The
    value is clamped: too many resolver threads hammer the upstream DNS
    and can trigger rate limiting."""
    value = get_worker_value("RECON_ATTACK_SURFACE_DISCOVERY_DNS_WORKERS", default=10)
    return max(1, min(20, value))
