"""Passive discovery data services: theHarvester parsing and crt.sh.

Owns theHarvester raw payload handling (console snapshot, normalized
snapshot, asset conversion, URL/IP/host extraction) and the Certificate
Transparency stage. Pure data logic: no process spawning, no report
mutations outside the passed structures.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from recon_attack_surface_discovery.shared.normalization import extract_url_host, normalize_ip_candidate


from recon_attack_surface_discovery.shared.errors import ToolInterruptedError

def find_theharvester_output_json(
    canonical_raw_json_path: Path,
    raw_output_base_path: Path,
    target_domain: str,
    started_at: float,
) -> Optional[Path]:
    candidates: List[Path] = []
    target_variants = {
        target_domain,
        target_domain.split(".", 1)[0],
        raw_output_base_path.stem,
        canonical_raw_json_path.stem,
    }
    for stem in target_variants:
        if stem:
            candidates.append(raw_output_base_path.parent / f"{stem}.json")

    def _fresh_mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    candidates.extend(sorted(raw_output_base_path.parent.glob("*.json"), key=_fresh_mtime, reverse=True))

    seen: set[Path] = set()
    fresh_candidates: List[Path] = []
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            if path.stat().st_mtime + 1 < started_at:
                continue
        except OSError:
            continue
        fresh_candidates.append(path)

    if canonical_raw_json_path in fresh_candidates:
        return canonical_raw_json_path
    # macOS/tmpd symlink identity: compare resolved forms too, so the
    # canonical path wins even when the raw listing spelled it differently.
    try:
        canonical_resolved = canonical_raw_json_path.resolve()
    except OSError:
        canonical_resolved = None
    if canonical_resolved is not None:
        for path in fresh_candidates:
            try:
                if path.resolve() == canonical_resolved:
                    return canonical_raw_json_path
            except OSError:
                continue
    return fresh_candidates[0] if fresh_candidates else None


def json_path_from_base(base_path: Path) -> Path:
    text = str(base_path)
    if text.lower().endswith(".json"):
        return base_path
    return Path(text + ".json")


def build_theharvester_command(theharvester_path: str, target_domain: str, raw_output_base_path: Path) -> Tuple[List[str], Optional[Path]]:
    path = Path(theharvester_path)
    base_args = ["-d", target_domain, "-b", "all", "-f", str(raw_output_base_path)]

    if path.is_dir():
        legacy_script = path / "theHarvester.py"
        venv_python = path / ".venv" / "bin" / "python"
        venv_binary_candidates = [path / ".venv" / "bin" / "theHarvester", path / ".venv" / "bin" / "theharvester"]
        for binary_path in venv_binary_candidates:
            if binary_path.is_file() and os.access(binary_path, os.X_OK):
                return [str(binary_path), *base_args], path

        if legacy_script.is_file() and venv_python.is_file():
            return [str(venv_python), str(legacy_script), *base_args], path

        # Do not synchronize or change a dependency environment during a scan.
        raise ToolInterruptedError(
            f"Prepared theHarvester entrypoint is missing: {path}. "
            "Review the installation and OS security logs before retrying."
        )

    return [theharvester_path, *base_args], None


def load_or_create_theharvester_raw_json(
    canonical_raw_json_path: Path,
    discovered_json_path: Optional[Path],
    completed: Any,
    target_domain: str,
    command: List[str],
    cwd: Optional[Path],
) -> Dict[str, Any]:
    del target_domain, command, cwd
    tool_payload: Any = None
    if discovered_json_path and discovered_json_path.is_file():
        try:
            tool_payload = json.loads(discovered_json_path.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            try:
                content = discovered_json_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = ""
            tool_payload = {
                "status": "theharvester-json-produced-but-not-valid-json",
                "path": str(discovered_json_path),
                "content": content,
            }

    if tool_payload is None:
        tool_payload = {
            "status": "theharvester-json-not-produced",
            "stdout": getattr(completed, "stdout", ""),
            "stderr": getattr(completed, "stderr", ""),
        }

    if not isinstance(tool_payload, dict):
        tool_payload = {"records": tool_payload}

    console_snapshot = build_theharvester_console_snapshot(
        tool_payload=tool_payload,
        stdout=getattr(completed, "stdout", ""),
        stderr=getattr(completed, "stderr", ""),
    )
    canonical_raw_json_path.parent.mkdir(parents=True, exist_ok=True)
    canonical_raw_json_path.write_text(json.dumps(console_snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
    return tool_payload


def build_theharvester_console_snapshot(tool_payload: Dict[str, Any], stdout: str = "", stderr: str = "") -> Dict[str, Dict[str, Any]]:
    text_sections = parse_theharvester_console_sections("\n".join(part for part in [stdout, stderr] if part))

    def values(*items: Iterable[Any]) -> List[str]:
        combined: List[str] = []
        for item in items:
            combined.extend([str(value) for value in item])
        return unique_preserve_order(combined)

    asns = values(
        collect_values_for_keys(tool_payload, {"asn", "asns", "autonomous_system", "autonomous_systems"}),
        text_sections.get("asns_found", []),
    )
    interesting_urls = values(
        collect_values_for_keys(
            tool_payload,
            {"interesting_url", "interesting_urls", "interestingurls", "interesting_link", "interesting_links", "interestinglinks"},
        ),
        text_sections.get("interesting_urls_found", []),
    )
    linkedin_users = values(
        collect_values_for_keys(tool_payload, {"linkedin", "linkedin_users", "linkedin_people", "linkedin_profiles"}),
        text_sections.get("linkedin_users_found", []),
    )
    ips = values(
        collect_values_for_keys(tool_payload, {"ip", "ips", "address", "addresses", "ip_address", "ip_addresses"}),
        text_sections.get("ips_found", []),
    )
    emails = values(
        collect_values_for_keys(tool_payload, {"email", "emails", "e_mail", "e_mails"}),
        text_sections.get("emails_found", []),
    )
    hosts = values(
        collect_values_for_keys(
            tool_payload,
            {"host", "hosts", "hostname", "hostnames", "subdomain", "subdomains", "vhost", "vhosts", "virtualhost", "virtualhosts"},
        ),
        text_sections.get("hosts_found", []),
    )

    return {
        "ASNS found": build_theharvester_section(asns),
        "Interesting Urls found": build_theharvester_section(interesting_urls),
        "LinkedIn users found": build_theharvester_section(linkedin_users),
        "IPs found": build_theharvester_section(ips),
        "Emails found": build_theharvester_section(emails),
        "Hosts found": build_theharvester_section(hosts),
    }


def build_theharvester_section(items: Iterable[Any]) -> Dict[str, Any]:
    values = unique_preserve_order(items)
    return {"count": len(values), "items": values}


def summarize_theharvester_console_snapshot_file(raw_json_path: Path) -> Dict[str, int]:
    expected_keys = [
        "ASNS found",
        "Interesting Urls found",
        "LinkedIn users found",
        "IPs found",
        "Emails found",
        "Hosts found",
    ]
    try:
        payload = json.loads(raw_json_path.read_text(encoding="utf-8"))
    except Exception:
        return {key: 0 for key in expected_keys}

    counts: Dict[str, int] = {}
    for key in expected_keys:
        section = payload.get(key) if isinstance(payload, dict) else None
        if isinstance(section, dict):
            count_value = section.get("count")
            if isinstance(count_value, int):
                counts[key] = count_value
                continue
            items = section.get("items")
            counts[key] = len(items) if isinstance(items, list) else 0
        else:
            counts[key] = 0
    return counts


def parse_theharvester_console_sections(text: str) -> Dict[str, List[str]]:
    sections: Dict[str, List[str]] = {}
    current_key: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        header_match = re.match(r"^\[\*\]\s+(.+?)(?::\s*\d+)?\s*$", line)
        if header_match:
            title = header_match.group(1).strip().rstrip(".")
            lower_title = title.lower()
            if lower_title.startswith("no ") and lower_title.endswith(" found"):
                possible_title = title[3:].strip()
                current_key = normalize_json_key(possible_title + " found")
                sections.setdefault(current_key, [])
            else:
                current_key = normalize_json_key(title)
                sections.setdefault(current_key, [])
            continue

        if current_key is None:
            continue
        if set(line) <= {"-"}:
            continue
        if line.startswith("[") and "]" in line:
            continue
        sections.setdefault(current_key, []).append(line)

    return {key: unique_preserve_order(values) for key, values in sections.items()}


def build_normalized_theharvester_snapshot(raw_payload: Dict[str, Any]) -> Dict[str, List[str]]:
    normalized: Dict[str, List[str]] = {
        "emails": [],
        "hosts": [],
        "subdomains": [],
        "ips": [],
        "urls": [],
        "interesting-urls": [],
        "people": [],
        "linkedin": [],
        "twitter": [],
        "asns": [],
        "vhosts": [],
        "dns-records": [],
        "ports": [],
        "banners": [],
        "takeovers": [],
        "sources": [],
    }

    normalized["emails"] = unique_preserve_order(
        [*collect_values_for_keys(raw_payload, {"email", "emails", "e_mail", "e_mails"}), *extract_emails_from_anywhere(raw_payload)]
    )
    normalized["hosts"] = unique_preserve_order(collect_theharvester_hosts(raw_payload))
    normalized["subdomains"] = unique_preserve_order(
        collect_values_for_keys(raw_payload, {"subdomain", "subdomains", "host", "hosts", "hostname", "hostnames"})
    )
    normalized["ips"] = unique_preserve_order(collect_theharvester_ips(raw_payload))
    normalized["urls"] = unique_preserve_order(collect_theharvester_urls(raw_payload))
    normalized["interesting-urls"] = unique_preserve_order(
        collect_values_for_keys(raw_payload, {"interesting_url", "interesting_urls", "interestingurls", "interesting_links", "interestinglinks"})
    )
    normalized["people"] = unique_preserve_order(
        collect_values_for_keys(raw_payload, {"person", "people", "name", "names", "employee", "employees"})
    )
    normalized["linkedin"] = unique_preserve_order(
        collect_values_for_keys(raw_payload, {"linkedin", "linkedin_people", "linkedin_profiles", "linkedin_links"})
    )
    normalized["twitter"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"twitter", "twitter_people", "twitter_profiles"}))
    normalized["asns"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"asn", "asns", "autonomous_system", "autonomous_systems"}))
    normalized["vhosts"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"vhost", "vhosts", "virtualhost", "virtualhosts"}))
    normalized["dns-records"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"dns", "dns_record", "dns_records", "records"}))
    normalized["ports"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"port", "ports", "open_port", "open_ports"}))
    normalized["banners"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"banner", "banners"}))
    normalized["takeovers"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"takeover", "takeovers"}))
    normalized["sources"] = unique_preserve_order(collect_values_for_keys(raw_payload, {"source", "sources", "module", "modules"}))
    return normalized


def get_raw_theharvester_payload(raw_json: Any) -> Any:
    if isinstance(raw_json, dict) and "raw" in raw_json:
        return raw_json.get("raw")
    return raw_json


def get_normalized_theharvester_snapshot(raw_json: Any) -> Dict[str, List[str]]:
    if isinstance(raw_json, dict) and isinstance(raw_json.get("normalized"), dict):
        result: Dict[str, List[str]] = {}
        for key, value in raw_json["normalized"].items():
            result[str(key)] = [str(item) for item in value] if isinstance(value, list) else []
        return result
    if isinstance(raw_json, dict):
        return build_normalized_theharvester_snapshot(raw_json)
    return build_normalized_theharvester_snapshot({"records": raw_json})


def summarize_theharvester_payload(raw_json: Any) -> Dict[str, int]:
    normalized = get_normalized_theharvester_snapshot(raw_json)
    return {key: len(value) for key, value in normalized.items() if isinstance(value, list)}


def convert_theharvester_json_to_assets(target_domain: str, raw_json: Dict[str, Any]) -> List[Dict[str, Any]]:
    assets: List[Dict[str, Any]] = []
    seen: set[Tuple[str, str]] = set()
    normalized = get_normalized_theharvester_snapshot(raw_json)

    def add_asset(value: str, target_type: str, notes: str) -> None:
        value = value.strip()
        if not value:
            return
        key = (target_type, value.lower())
        if key in seen:
            return
        seen.add(key)
        assets.append({"value": value, "type": target_type, "notes": notes})

    add_asset(target_domain, "domain", "theHarvester input-domain")

    for ip_value in normalized.get("ips", []):
        normalized_ip = normalize_ip_candidate(ip_value)
        if normalized_ip:
            add_asset(normalized_ip, "ip", "theHarvester ips")

    host_candidates: List[str] = []
    host_candidates.extend(normalized.get("hosts", []))
    host_candidates.extend(normalized.get("subdomains", []))
    host_candidates.extend(normalized.get("vhosts", []))
    for host_value in host_candidates:
        host, attached_ip = normalize_harvester_host_candidate(host_value)
        if not host:
            # A bare IP attachment without a usable host name: keep the
            # IP — the standardization trust demotion governs it.
            if attached_ip:
                add_asset(attached_ip, "ip", "theHarvester host-ip")
            continue
        # Scope boundary: theHarvester routinely returns third-party
        # hostnames. Only the target domain and its subdomains may become
        # assets (and later scan targets) — mirrors the URL branch below;
        # an out-of-scope host's resolved address must never enter the
        # scan pool.
        if host != target_domain and not host.endswith("." + target_domain):
            continue
        if attached_ip:
            add_asset(attached_ip, "ip", "theHarvester host-ip")
        target_type = "domain" if host == target_domain else "subdomain"
        add_asset(host, target_type, "theHarvester hosts")

    # Hosts extracted from harvested URLs are infrastructure candidates too.
    for url_value in normalized.get("urls", []):
        host, _ = normalize_harvester_host_candidate(str(url_value))
        if not host:
            continue
        if host != target_domain and not host.endswith("." + target_domain):
            continue
        target_type = "domain" if host == target_domain else "subdomain"
        add_asset(host, target_type, "theHarvester urls")

    return assets


def collect_theharvester_url_observations(target_domain: str, raw_json: Any) -> List[Dict[str, Any]]:
    """Preserve harvested URLs as web observations with provenance.

    URLs are recorded as observations only; they never become dashboard
    assets and never widen the scan scope by themselves.
    """
    normalized = get_normalized_theharvester_snapshot(raw_json)
    observations: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for url_value in [*normalized.get("interesting-urls", []), *normalized.get("urls", [])]:
        value = str(url_value).strip()
        if not value or value.lower() in seen:
            continue
        parsed = normalize_harvester_url_candidate(value)
        if not parsed:
            continue
        seen.add(parsed.lower())
        host = extract_url_host(parsed)
        if host == target_domain:
            scope_status = "in-scope"
        elif host.endswith("." + target_domain):
            scope_status = "in-scope"
        else:
            scope_status = "external"
        observations.append({
            "value": parsed,
            "kind": "url",
            "source-url": None,
            "source-type": "theHarvester",
            "discovery-method": "osint",
            "page-depth": None,
            "artifact-depth": None,
            "scope-status": scope_status,
            "validation-status": "unvalidated",
            "classification-reason": "osint-url",
        })
    return observations


def collect_theharvester_hosts(raw_json: Any) -> List[str]:
    payload = get_raw_theharvester_payload(raw_json)
    return unique_preserve_order(
        collect_values_for_keys(
            payload,
            {
                "host",
                "hosts",
                "hostname",
                "hostnames",
                "subdomain",
                "subdomains",
                "vhost",
                "vhosts",
                "virtualhost",
                "virtualhosts",
            },
        )
    )


def collect_theharvester_ips(raw_json: Any) -> List[str]:
    payload = get_raw_theharvester_payload(raw_json)
    candidates = [
        *collect_values_for_keys(payload, {"ip", "ips", "address", "addresses", "ip_address", "ip_addresses"}),
        *extract_ips_from_anywhere(payload),
    ]
    result: List[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        ip_value = normalize_ip_candidate(candidate)
        if ip_value and ip_value not in seen:
            seen.add(ip_value)
            result.append(ip_value)
    return result


def collect_theharvester_urls(raw_json: Any) -> List[str]:
    """Collect URL-shaped values; people/profile names are never URLs."""
    payload = get_raw_theharvester_payload(raw_json)
    candidates = [
        *collect_values_for_keys(
            payload,
            {
                "url",
                "urls",
                "link",
                "links",
                "uri",
                "uris",
                "interesting_url",
                "interesting_urls",
                "interestingurls",
                "interesting_link",
                "interesting_links",
                "interestinglinks",
                "linkedin_links",
            },
        ),
        *extract_urls_from_anywhere(payload),
    ]
    urls: List[str] = []
    for candidate in candidates:
        normalized = normalize_harvester_url_candidate(candidate)
        if normalized and normalized not in urls:
            urls.append(normalized)
    return urls


def collect_values_for_keys(value: Any, wanted_keys: set[str]) -> List[str]:
    result: List[str] = []
    normalized_wanted_keys = {normalize_json_key(key) for key in wanted_keys}

    def walk(node: Any, parent_is_match: bool = False) -> None:
        if isinstance(node, dict):
            for key, item in node.items():
                normalized_key = normalize_json_key(key)
                matched = normalized_key in normalized_wanted_keys
                if matched:
                    result.extend(flatten_scalar_strings(item))
                    # Values under a matched key are already collected by
                    # flatten_scalar_strings; re-walking them appended
                    # every scalar a second time.
                    continue
                walk(item, parent_is_match=False)
            return
        if isinstance(node, list):
            for item in node:
                walk(item, parent_is_match=parent_is_match)
            return
        if parent_is_match and isinstance(node, (str, int, float)):
            result.append(str(node))

    walk(value)
    return result


def normalize_json_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


def flatten_scalar_strings(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float)):
        return [str(value)]
    if isinstance(value, list):
        result: List[str] = []
        for item in value:
            result.extend(flatten_scalar_strings(item))
        return result
    if isinstance(value, dict):
        result: List[str] = []
        preferred_keys = [
            "host",
            "hosts",
            "hostname",
            "hostnames",
            "name",
            "domain",
            "subdomain",
            "subdomains",
            "vhost",
            "vhosts",
            "ip",
            "ips",
            "address",
            "addresses",
            "url",
            "urls",
            "link",
            "links",
            "profile",
            "profiles",
            "value",
        ]
        normalized_map = {normalize_json_key(key): key for key in value.keys()}
        for key in preferred_keys:
            normalized_key = normalize_json_key(key)
            if normalized_key in normalized_map:
                result.extend(flatten_scalar_strings(value[normalized_map[normalized_key]]))
        return result
    return []


def collect_all_scalar_strings(value: Any) -> List[str]:
    result: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for item in node.values():
                walk(item)
            return
        if isinstance(node, list):
            for item in node:
                walk(item)
            return
        if isinstance(node, (str, int, float)):
            result.append(str(node))

    walk(value)
    return result


def extract_urls_from_anywhere(value: Any) -> List[str]:
    result: List[str] = []
    url_re = re.compile(r"https?://[^\s\"'<>),]+", flags=re.IGNORECASE)
    for text in collect_all_scalar_strings(value):
        result.extend(match.group(0).rstrip(".]}") for match in url_re.finditer(text))
    return unique_preserve_order(result)


def extract_emails_from_anywhere(value: Any) -> List[str]:
    result: List[str] = []
    email_re = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    for text in collect_all_scalar_strings(value):
        result.extend(match.group(0) for match in email_re.finditer(text))
    return unique_preserve_order(result)


def extract_ips_from_anywhere(value: Any) -> List[str]:
    result: List[str] = []
    ipv4_re = re.compile(r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9.])")
    # Candidate token with at least two colons and hex segments. Every
    # candidate — IPv4 and IPv6 alike — is validated with ipaddress so
    # timestamps, MAC addresses, version strings and single-colon ratios
    # are rejected.
    ipv6_re = re.compile(r"(?<![\w.:])\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\]?(?![\w.:])")
    for text in collect_all_scalar_strings(value):
        for match in ipv4_re.finditer(text):
            try:
                result.append(str(ipaddress.ip_address(match.group(0))))
            except ValueError:
                continue
        for match in ipv6_re.finditer(text):
            candidate = match.group(0).strip("[]")
            if ":" not in candidate:
                continue
            if candidate.count(":") < 2:
                continue
            try:
                result.append(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
    return unique_preserve_order(result)


def unique_preserve_order(values: Iterable[Any]) -> List[str]:
    result: List[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result


def normalize_harvester_host_candidate(raw_value: str) -> Tuple[Optional[str], Optional[str]]:
    value = str(raw_value).strip().strip('"').strip("'")
    if not value or "@" in value:
        return None, None

    attached_ip: Optional[str] = None
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        host = parsed.hostname or ""
    else:
        host = value.split("/", 1)[0].strip()

    if host.startswith("[" ) and "]" in host:
        ip_candidate = host.strip("[]")
        return None, normalize_ip_candidate(ip_candidate)

    if ":" in host and host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        ip_candidate = normalize_ip_candidate(right)
        if ip_candidate:
            host = left
            attached_ip = ip_candidate
        elif right.isdigit():
            host = left

    host = host.strip().rstrip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    if not host or not looks_like_domain(host):
        return None, attached_ip
    return host, attached_ip


def normalize_harvester_url_candidate(raw_value: str) -> Optional[str]:
    value = str(raw_value).strip().strip('"').strip("'").rstrip(".,;)]")
    if not value:
        return None
    if value.startswith("//"):
        value = "https:" + value
    if not value.startswith(("http://", "https://")):
        host_candidate = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().rstrip(".").lower()
        if "/" not in value or not looks_like_domain(host_candidate):
            return None
        value = "https://" + value
    parsed = urllib.parse.urlparse(value)
    if not parsed.hostname:
        return None
    return value


def looks_like_domain(value: str) -> bool:
    return bool(re.match(r"^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$", value, flags=re.IGNORECASE))


def apply_theharvester_summary(
    report: Dict[str, Any],
    target_domain: str,
    raw_json_path: Path,
    raw_harvester_json: Dict[str, Any],
    converted_assets: List[Dict[str, Any]],
    api_sources: List[str],
    returncode: int,
) -> None:
    summary = report.setdefault("summary", {})
    summary["theharvester-enabled"] = True
    summary["theharvester-domain"] = target_domain
    summary["theharvester-source"] = "all"
    summary["theharvester-return-code"] = returncode
    summary["theharvester-raw-json"] = str(raw_json_path)
    summary["theharvester-converted-assets-total"] = len(converted_assets)
    summary["theharvester-api-key-sources-total"] = len(api_sources)
    summary["theharvester-api-key-sources"] = api_sources
    raw_payload = get_raw_theharvester_payload(raw_harvester_json)
    summary["theharvester-raw-keys"] = sorted([str(key) for key in raw_payload.keys()]) if isinstance(raw_payload, dict) else []
    summary["theharvester-normalized-counts"] = summarize_theharvester_payload(raw_harvester_json)
    url_observations = collect_theharvester_url_observations(target_domain, raw_harvester_json)
    summary["theharvester-url-observations-total"] = len(url_observations)
    report["theharvester-url-observations"] = url_observations


def merge_discovered_assets(sources: Dict[str, List[Dict[str, Any]]], target_domain: str) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = [{"value": target_domain, "type": "domain", "notes": "Target domain"}]
    for source_name, items in sources.items():
        for item in items:
            if not isinstance(item, dict):
                continue
            clone = dict(item)
            notes = str(clone.get("notes", "")).strip()
            clone["notes"] = "; ".join(part for part in (notes, source_name) if part)
            merged.append(clone)
    return unique_asset_records(merged)


def unique_asset_records(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    result: List[Dict[str, Any]] = []
    index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for item in assets:
        value = str(item.get("value", "")).strip()
        asset_type = str(item.get("type", "")).strip()
        if not value or asset_type not in {"ip", "domain", "subdomain"}:
            continue
        key = (asset_type, value.lower())
        if key in index:
            old_notes = str(index[key].get("notes", "")).strip()
            new_notes = str(item.get("notes", "")).strip()
            note_parts = []
            for part in (old_notes + "; " + new_notes).split(";"):
                part = part.strip()
                if part and part not in note_parts:
                    note_parts.append(part)
            if note_parts:
                index[key]["notes"] = "; ".join(note_parts)
            continue
        clone = dict(item)
        index[key] = clone
        result.append(clone)
    return result


def get_certificate_transparency_timeout() -> int:
    raw = os.environ.get("RECON_ATTACK_SURFACE_DISCOVERY_CRTSH_TIMEOUT", "180").strip()
    try:
        value = int(raw)
    except ValueError:
        return 180
    return max(10, value)


def _fetch_certificate_transparency(request: urllib.request.Request, timeout: int) -> Any:
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def format_command(command: Iterable[Any]) -> str:
    return " ".join(shlex.quote(str(part)) for part in command)


def format_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m {seconds}s"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"
