from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import urllib.parse
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional

from recon_attack_surface_discovery.shared.contracts import ConsolePort
from recon_attack_surface_discovery.shared.models import DEFAULT_PORTS, NormalizedAsset, RunConfig
from recon_attack_surface_discovery.shared.normalization import DOMAIN_RE, IP_RANGE_RE
from recon_attack_surface_discovery.shared.errors import InputValidationError
from recon_attack_surface_discovery.shared.net import resolve_addresses
from recon_attack_surface_discovery.infrastructure.workspace import RESULTS_DIR


class InputService:
    """Validates CLI input, normalizes assets, resolves host IPs, and builds run config."""

    def __init__(self, display: Optional[ConsolePort] = None):
        self._display = display

    @property
    def display(self) -> ConsolePort:
        if self._display is None:
            # Historical constructor compatibility; normal app wiring injects this.
            from recon_attack_surface_discovery.compatibility import default_console
            self._display = default_console()
        return self._display

    def resolve_domain_input(self, raw_domain: Optional[str]) -> str:
        if raw_domain is None:
            raw_domain = self.display.prompt("Add target domain").strip()
        domain = self.normalize_domain_input(raw_domain)
        if not domain:
            raise InputValidationError("Target domain is required")
        if not DOMAIN_RE.match(domain):
            raise InputValidationError(f"Invalid domain value: {raw_domain}")
        return domain

    def normalize_domain_input(self, raw_value: str) -> str:
        raw_value = raw_value.strip().strip('"').strip("'")
        if not raw_value:
            return ""
        if "://" in raw_value:
            parsed = urllib.parse.urlparse(raw_value)
            host = parsed.hostname or ""
        else:
            host = raw_value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.strip().rstrip(".").lower()
        if host.startswith("*."):
            host = host[2:]
        return host

    def resolve_assets_path(self, raw_path: Optional[str]) -> Path:
        """Legacy helper kept for service-level compatibility with old JSON input."""
        if raw_path is None:
            raw_path = self.display.prompt("Add repository").strip()
        raw_path = raw_path.strip().strip('"').strip("'")
        if not raw_path:
            raise InputValidationError("Assets JSON path is required")
        path = Path(os.path.expanduser(raw_path)).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Assets file does not exist: {path}")
        return path

    def configure_pipeline(self) -> RunConfig:
        self.print_passive_osint()
        dns_profile, dns_wordlist = self.configure_dns_bruteforce()
        status_codes = self.configure_status_codes()
        seed_status_codes = self.configure_seed_status()
        port_config = self.configure_ports()
        port_states = self.configure_port_states()
        web_enabled, web_page_depth, web_artifact_depth = self.configure_web_discovery()
        return RunConfig(
            ports=port_config.ports,
            full_scan=port_config.full_scan,
            dns_bruteforce_profile=dns_profile,
            dns_wordlist_path=dns_wordlist,
            status_codes=status_codes,
            port_states=port_states,
            seed_status_codes=seed_status_codes,
            web_discovery=web_enabled,
            web_page_depth=web_page_depth,
            web_artifact_depth=web_artifact_depth,
        )

    def print_passive_osint(self) -> None:
        self.display.write(
            "PASSIVE OSINT",
            [
                self.display.param("stage", "passive asset discovery from public sources"),
                self.display.param("tools", "theHarvester + Certificate Transparency (crt.sh)"),
                self.display.param("status", "always enabled"),
            ],
        )

    def configure_dns_bruteforce(self) -> tuple[str, Optional[str]]:
        self.display.write(
            "DNS DISCOVERY",
            [
                self.display.param("stage", "active DNS discovery by wordlist bruteforce"),
                self.display.param("tool", "Gobuster DNS"),
                self.display.param("lists", "downloaded from SecLists/Discovery/DNS"),
                "",
                "[1] Disabled",
                "[2] Small wordlist (5,000 entries)",
                f"{self.display.sub_indent}source: SecLists/Discovery/DNS/subdomains-top1million-5000.txt",
                "[3] Medium wordlist (20,000 entries)",
                f"{self.display.sub_indent}source: SecLists/Discovery/DNS/subdomains-top1million-20000.txt",
                "[4] Large wordlist (110,000 entries)",
                f"{self.display.sub_indent}source: SecLists/Discovery/DNS/subdomains-top1million-110000.txt",
                "[5] Custom wordlist (one DNS label per line)",
            ],
        )
        raw = self.display.prompt("Select DNS profile", 1).strip().lower()
        if raw in {"", "1", "disabled", "off", "no", "n"}:
            return "disabled", None
        if raw in {"2", "small"}:
            return "small", None
        if raw in {"3", "medium"}:
            return "medium", None
        if raw in {"4", "large"}:
            return "large", None
        if raw in {"5", "custom"}:
            path = Path(os.path.expanduser(self.display.prompt("Add local wordlist path").strip().strip('"').strip("'"))).resolve()
            self.validate_custom_wordlist(path)
            return "custom", str(path)
        raise InputValidationError(f"Unknown DNS bruteforce mode: {raw}")

    def validate_custom_wordlist(self, path: Path) -> None:
        if not path.is_file():
            raise InputValidationError(f"Wordlist does not exist: {path}")
        if not os.access(path, os.R_OK):
            raise InputValidationError(f"Wordlist is not readable: {path}")
        valid = 0
        invalid: List[str] = []
        seen: set[str] = set()
        for line_number, raw_line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            value = raw_line.strip().lower().rstrip(".")
            if not value or value.startswith("#"):
                continue
            if any(char.isspace() for char in value) or "://" in value or "/" in value:
                invalid.append(f"line {line_number}: {raw_line[:80]}")
                continue
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
                invalid.append(f"line {line_number}: {raw_line[:80]}")
                continue
            if value not in seen:
                seen.add(value)
                valid += 1
        if invalid:
            preview = "; ".join(invalid[:5])
            raise InputValidationError(f"Wordlist contains invalid entries ({len(invalid)}): {preview}")
        if valid == 0:
            raise InputValidationError("Wordlist does not contain valid entries")
        self.display.write("WORDLIST VALIDATION", [
            self.display.param("path", path),
            self.display.param("entries", valid),
            self.display.param("format", "one DNS label per line"),
            self.display.param("status", "accepted"),
        ])

    def configure_status_codes(self) -> Optional[List[int]]:
        self.display.write(
            "HTTP STATUS FILTER",
            [
                "[1] All valid HTTP responses",
                "[2] Exact status codes, for example 200,201,301,403",
                "[3] Status classes, for example: 2xx 3xx",
            ],
        )
        raw = self.display.prompt("Select HTTP status filter", 1).strip().lower()
        if raw in {"", "1", "all"}:
            return None
        if raw in {"2", "custom", "exact"}:
            values = self.display.prompt("Add HTTP status codes (comma-separated)").strip()
            codes: List[int] = []
            seen: set[int] = set()
            for part in values.split(","):
                part = part.strip()
                if not part.isdigit():
                    raise InputValidationError(f"Invalid HTTP status code: {part}")
                code = int(part)
                if code < 100 or code > 599:
                    raise InputValidationError(f"HTTP status code out of range: {code}")
                if code not in seen:
                    seen.add(code); codes.append(code)
            if not codes:
                raise InputValidationError("HTTP status-code list must not be empty")
            codes.sort()
            self.display.write("HTTP STATUS FILTER ACTIVE", [self.display.param("mode", "exact codes"), self.display.param("codes", ",".join(str(code) for code in codes))])
            return codes
        if raw in {"3", "range", "ranges", "classes"}:
            values = self.display.prompt("Add HTTP status classes (example: 2xx 3xx)").strip().lower().split()
            if not values:
                raise InputValidationError("HTTP status-class list must not be empty")
            allowed = {"1xx", "2xx", "3xx", "4xx", "5xx"}
            invalid = [value for value in values if value not in allowed]
            if invalid:
                raise InputValidationError(f"Invalid HTTP status class: {', '.join(invalid)}")
            classes = sorted(set(values), key=lambda item: int(item[0]))
            codes = [code for item in classes for code in range(int(item[0]) * 100, int(item[0]) * 100 + 100)]
            self.display.write("HTTP STATUS FILTER ACTIVE", [self.display.param("mode", "status classes"), self.display.param("classes", " ".join(classes))])
            return codes
        raise InputValidationError(f"Unknown HTTP status filter mode: {raw}")

    def configure_seed_status(self) -> Optional[List[int]]:
        """Interactive web-crawl seed admission filter.

        Distinct from the export-level HTTP status filter: this decides
        which validated HTTP answers admit a host as a crawler seed.
        The standard 2xx/3xx admission stays the default."""
        self.display.write(
            "WEB CRAWL SEED FILTER",
            [
                self.display.param("stage", "which HTTP-validated hosts become web-discovery seeds"),
                self.display.param("export filter", "configured separately below (HTTP STATUS FILTER)"),
                "",
                "[1] Standard: 2xx/3xx answers (default)",
                "[2] All valid HTTP answers (100-599)",
                "[3] Exact status codes, for example 200,301,403",
            ],
        )
        raw = self.display.prompt("Select web crawl seed filter", 1).strip().lower()
        if raw in {"", "1", "standard", "default"}:
            return None
        if raw in {"2", "all", "any"}:
            self.display.write("WEB CRAWL SEED FILTER ACTIVE", [self.display.param("mode", "all valid HTTP answers"), self.display.param("codes", "100-599")])
            return list(range(100, 600))
        if raw in {"3", "custom", "exact"}:
            values = self.display.prompt("Add seed status codes (comma-separated)").strip()
            codes: List[int] = []
            seen: set[int] = set()
            for part in values.split(","):
                part = part.strip()
                if not part.isdigit():
                    raise InputValidationError(f"Invalid seed status code: {part}")
                code = int(part)
                if code < 100 or code > 599:
                    raise InputValidationError(f"Seed status code out of range: {code}")
                if code not in seen:
                    seen.add(code); codes.append(code)
            if not codes:
                raise InputValidationError("Seed status-code list must not be empty")
            codes.sort()
            self.display.write("WEB CRAWL SEED FILTER ACTIVE", [self.display.param("mode", "exact codes"), self.display.param("codes", ",".join(str(code) for code in codes))])
            return codes
        raise InputValidationError(f"Unknown web crawl seed filter mode: {raw}")

    def configure_ports(self) -> RunConfig:
        default_csv = ",".join(str(port) for port in DEFAULT_PORTS)
        self.display.write(
            "PORTS",
            [
                self.display.param("default", default_csv),
                "",
                "[1] Default port profile",
                "[2] Custom comma-separated ports",
                "[3] Full TCP scan (1-65535)",
            ],
        )
        raw = self.display.prompt("Select port profile", 1).strip().lower()

        if raw in {"3", "full", "all", "full-scan", "full_scan"}:
            self.display.write("PORTS ACTIVE", [self.display.param("mode", "full TCP scan"), self.display.param("ports", "1-65535 (nmap -p-)")])
            return RunConfig(ports=[], full_scan=True)

        if raw == "2":
            raw = self.display.prompt("Add custom TCP ports (comma-separated)").strip()

        if raw in {"", "1", "default"}:
            raw = default_csv

        ports = self.parse_ports_input(raw)
        self.display.write("PORTS ACTIVE", [self.display.param("mode", "selected TCP ports"), self.display.param("ports", ",".join(str(port) for port in ports))])
        return RunConfig(ports=ports, full_scan=False)

    def configure_port_states(self) -> str:
        self.display.write("PORT STATUS FILTER", [
            self.display.param("stage", "filter reported ports after scanning; scan scope is unchanged"),
            "",
            "[1] Open only (service accepts connections)",
            "[2] Filtered only (state cannot be determined due to filtering)",
            "[3] Open + filtered",
            "[4] All observed states (including closed and unknown)",
        ])
        options = {"1": "open", "2": "filtered", "3": "open-filtered", "4": "all"}
        while True:
            choice = self.display.prompt("Select exported port states", 1).strip() or "1"
            if choice in options:
                selected = options[choice]
                self.display.write("PORT STATUS ACTIVE", [
                    self.display.param("filter", selected),
                    self.display.param("scope", "dashboard JSON; diagnostic log retains observations"),
                ])
                return selected
            self.display.input_error(f"Invalid choice: {choice}. Enter 1, 2, 3, 4 or press Enter.")

    def configure_web_discovery(self) -> tuple[bool, Optional[int], Optional[int]]:
        """Interactive web asset discovery menu: enable flag + two depths."""
        self.display.write(
            "WEB ASSET DISCOVERY",
            [
                self.display.param("stage", "address discovery through permitted web pages and artifacts"),
                self.display.param("method", "static analysis only, no code execution"),
                self.display.param("transport", "internal HTTP client, GET only"),
                "",
                "[1] Enabled (standard policy)",
                "[2] Disabled",
            ],
        )
        while True:
            choice = self.display.prompt("Enable web asset discovery", 1).strip().lower()
            if choice in {"", "1", "enabled", "yes", "y", "on"}:
                enabled = True
                break
            if choice in {"2", "disabled", "no", "n", "off"}:
                enabled = False
                break
            self.display.input_error(f"Invalid choice: {choice}. Enter 1, 2 or press Enter.")
        if not enabled:
            self.display.write("WEB ASSET DISCOVERY ACTIVE", [self.display.param("status", "disabled")])
            return False, None, None
        page_depth = self.configure_web_page_depth()
        artifact_depth = self.configure_web_artifact_depth()
        self.display.write("WEB ASSET DISCOVERY ACTIVE", [
            self.display.param("page depth", "unlimited" if page_depth is None else page_depth),
            self.display.param("artifact depth", "unlimited" if artifact_depth is None else artifact_depth),
            self.display.param("budgets", "hard limits always apply"),
        ])
        return True, page_depth, artifact_depth

    def configure_web_page_depth(self) -> Optional[int]:
        self.display.write(
            "PAGE NAVIGATION DEPTH",
            [
                self.display.param("0", "Initial pages only"),
                self.display.param("1-N", "Follow page navigation"),
                self.display.param("unlimited", "Subject to discovery budgets"),
            ],
        )
        while True:
            raw = self.display.prompt("Page depth", 5).strip().lower()
            try:
                return self.parse_web_depth_value(raw, default=5)
            except InputValidationError as exc:
                self.display.input_error(str(exc))

    def configure_web_artifact_depth(self) -> Optional[int]:
        self.display.write(
            "ARTIFACT DEPTH",
            [
                self.display.param("0", "Pages only"),
                self.display.param("1", "Direct dependencies"),
                self.display.param("2-50", "Follow dependency chains"),
                self.display.param("unlimited", "Subject to discovery budgets"),
            ],
        )
        while True:
            raw = self.display.prompt("Artifact depth", 1).strip().lower()
            try:
                return self.parse_web_depth_value(raw, default=1)
            except InputValidationError as exc:
                self.display.input_error(str(exc))

    def parse_web_depth_value(self, raw: str, default: int, maximum: int = 50) -> Optional[int]:
        """Depth values: 0..maximum, or 'unlimited' (None = bounded by budgets)."""
        value = str(raw).strip().lower()
        if not value:
            return default
        if value in {"unlimited", "none", "inf", "infinite"}:
            return None
        if not value.isdigit():
            raise InputValidationError(f"Invalid depth value: {value}")
        depth = int(value)
        if depth < 0 or depth > maximum:
            raise InputValidationError(f"Depth out of range (0-{maximum} or unlimited): {depth}")
        return depth

    def parse_web_depth_cli(self, raw: Optional[str], default: int, flag: str) -> Optional[int]:
        if raw is None:
            return default
        try:
            return self.parse_web_depth_value(raw, default=default)
        except InputValidationError as exc:
            raise InputValidationError(f"{flag}: {exc}") from exc

    def parse_ports_input(self, raw: str) -> List[int]:
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if not parts:
            raise InputValidationError("Ports list must not be empty")
        ports: List[int] = []
        seen: set[int] = set()
        for part in parts:
            if not part.isdigit():
                raise InputValidationError(f"Invalid port value: {part}")
            port = int(part)
            if port < 1 or port > 65535:
                raise InputValidationError(f"Port out of range: {port}")
            if port not in seen:
                seen.add(port)
                ports.append(port)
        ports.sort()
        return ports

    def build_output_path_for_domain(self, domain: str) -> Path:
        timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_stem = self.safe_output_stem(domain) or "domain"
        return RESULTS_DIR / f"{safe_stem}_{timestamp}.json"

    def build_theharvester_raw_base_path(self, domain: str) -> Path:
        """Canonical raw theHarvester output path without timestamp.

        theHarvester may rewrite the -f value depending on its internal formatter.
        The pipeline still writes its own canonical copy to this path so the user
        always knows where the complete raw OSINT artifact is stored.
        """
        safe_stem = self.safe_output_stem(domain) or "domain"
        return RESULTS_DIR / f"{safe_stem}-theharvester"

    def safe_output_stem(self, value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")

    def build_output_path(self, assets_path: Path) -> Path:
        """Legacy helper kept for old JSON-input compatibility."""
        timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", assets_path.stem).strip("._") or "assets"
        return RESULTS_DIR / f"{safe_stem}_{timestamp}.json"

    def load_assets(self, path: Path) -> List[Dict[str, Any]]:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
            raise InputValidationError("Input JSON must contain top-level key 'assets' as a list")
        return data["assets"]

    def normalize_asset_record(self, item: Dict[str, Any], index: int = 1) -> NormalizedAsset:
        if not isinstance(item, dict):
            raise InputValidationError(f"Asset #{index} must be an object")
        value = str(item.get("value", "")).strip()
        if not value:
            raise InputValidationError(f"Asset #{index} is missing 'value'")
        notes = str(item.get("notes", "")).strip()
        target_type = self.normalize_target_type(str(item.get("type", "")).strip(), value)
        scan_host = self.derive_scan_host(value, target_type)
        return NormalizedAsset(target=value, target_type=target_type, scan_host=scan_host, notes=notes)

    def normalize_assets(self, raw_assets: List[Dict[str, Any]]) -> List[NormalizedAsset]:
        normalized: List[NormalizedAsset] = []
        for index, item in enumerate(raw_assets, start=1):
            normalized.append(self.normalize_asset_record(item, index=index))
        return normalized

    def count_assets_by_type(self, assets: List[NormalizedAsset]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for asset in assets:
            counts[asset.target_type] = counts.get(asset.target_type, 0) + 1
        return counts

    def analyze_dependency_state(self, assets: List[NormalizedAsset]) -> Dict[str, int]:
        ip_groups: Dict[str, bool] = {}
        unresolved_assets = 0
        for asset in assets:
            if asset.target_type == "ip":
                ip_groups[asset.target] = True
                continue
            addresses = asset.target_ips or ((asset.target_ip,) if asset.target_ip else ())
            if not addresses:
                unresolved_assets += 1
                continue
            for address in addresses:
                ip_groups[address] = True
        return {
            "ip_groups": len(ip_groups),
            "unresolved_assets": unresolved_assets,
        }

    def attach_target_ips(self, assets: List[NormalizedAsset]) -> List[NormalizedAsset]:
        """Legacy helper; expands assets so every resolved IP gets its own record."""
        cache: Dict[str, List[str]] = {}
        result: List[NormalizedAsset] = []
        for asset in assets:
            if asset.target_type == "ip":
                result.append(replace(asset, target_ip=asset.target, target_ips=(asset.target,)))
                continue
            if asset.scan_host not in cache:
                cache[asset.scan_host] = self.resolve_host_addresses(asset.scan_host)
            addresses = cache.get(asset.scan_host) or []
            result.append(replace(
                asset,
                target_ip=addresses[0] if addresses else None,
                target_ips=tuple(addresses),
            ))
        return result

    def resolve_host_ip(self, host: str) -> Optional[str]:
        addresses = self.resolve_host_addresses(host)
        return addresses[0] if addresses else None

    def resolve_host_addresses(self, host: str) -> List[str]:
        """Resolve a host to every IPv4 and IPv6 address, in DNS answer order.

        Bounded: a black-holed resolver must not stall the pipeline, so
        the lookup waits at most the shared resolve timeout and degrades
        to "unresolved" (an empty answer is an already-handled case)."""
        return resolve_addresses(host)

    def normalize_target_type(self, raw_type: str, value: str) -> str:
        raw_type = raw_type.lower()
        if raw_type in {"domain", "subdomain", "ip"}:
            return raw_type
        if self.is_url(value):
            return "url"
        if self.is_ip_or_cidr(value):
            return "ip"
        if DOMAIN_RE.match(value):
            return "domain"
        return "domain"

    def derive_scan_host(self, value: str, target_type: str) -> str:
        if target_type == "url":
            parsed = urllib.parse.urlparse(value if "://" in value else f"https://{value}")
            host = parsed.hostname
            if not host:
                raise InputValidationError(f"Unable to derive host from URL: {value}")
            return host.strip().lower()
        return value.strip().lower()

    def is_url(self, value: str) -> bool:
        return value.startswith("http://") or value.startswith("https://")

    def is_ip_or_cidr(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            pass
        if IP_RANGE_RE.match(value):
            try:
                ipaddress.ip_network(value, strict=False)
                return True
            except ValueError:
                return False
        return False
