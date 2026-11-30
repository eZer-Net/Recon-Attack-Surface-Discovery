"""Graph and export services.

IP-group map, asset relations, dashboard import payload construction
and pipeline.json serialization views. The dashboard contract is owned
exclusively by this module.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from recon_attack_surface_discovery.shared.normalization import extract_asset_host
from recon_attack_surface_discovery.services.export_policy import ExportPolicy
from recon_attack_surface_discovery.web_discovery.normalization import canonical_url, report_safe_url
# Historical graph exports remain aliases to the formatting owner.
from recon_attack_surface_discovery.services.source_notes import (
    first_group_ip_notes, recon_asset_notes, recon_found_sources,
    recon_infrastructure_status, recon_ip_notes,
)


def build_recon_import_payload(
    report: Dict[str, Any], *, url_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    assets: List[Dict[str, Any]] = []
    relations: List[Dict[str, Any]] = []
    bindings: List[Dict[str, Any]] = []
    asset_ids: Dict[Tuple[str, str], int] = {}

    def add_asset(
        value: str,
        asset_type: str,
        notes: str = "",
        ports: Optional[List[Dict[str, Any]]] = None,
        status_code: Optional[int] = None,
    ) -> int:
        key = (asset_type, value.strip() if asset_type == "url" else value.strip().lower())
        if key in asset_ids:
            asset_id = asset_ids[key]
            existing = assets[asset_id - 1]
            if asset_type != "ip" and isinstance(status_code, int) and "statusCode" not in existing:
                existing["statusCode"] = status_code
            if asset_type == "ip" and ports:
                existing["ports"] = merge_recon_ports([*existing.get("ports", []), *ports])
            return asset_id
        asset_id = len(assets) + 1
        item: Dict[str, Any] = {"id": asset_id, "value": value, "type": asset_type}
        if notes.strip():
            item["notes"] = notes.strip()[:20000]
        if asset_type == "ip" and ports:
            item["ports"] = ports
        if asset_type != "ip" and isinstance(status_code, int):
            item["statusCode"] = status_code
        assets.append(item)
        asset_ids[key] = asset_id
        return asset_id

    policy = ExportPolicy(report)
    groups = [group for group in report.get("ips", []) if isinstance(group, dict) and policy.group_allowed(group)]

    # Pass 1: register every asset globally so relation parents can be
    # found across IP groups (a domain may live in a different group
    # than its subdomains).
    port_filter = report.get("summary", {}).get("port-state-filter", "all")
    allowed_states = {"open": {"open"}, "filtered": {"filtered"}, "open-filtered": {"open", "filtered"}}.get(port_filter)
    ip_ids: Dict[int, int] = {}
    domain_ids: Dict[str, int] = {}
    host_ids: Dict[Any, int] = {}
    for index, group in enumerate(groups):
        ip_value = str(group.get("ip", "")).strip()
        ports = recon_ports_from_group(group)
        if allowed_states is not None:
            ports = [port for port in ports if port["state"] in allowed_states]
        ip_ids[index] = add_asset(
            ip_value, "ip", recon_ip_notes(group), ports
        ) if ip_value else 0
        for key in ("domains", "subdomains"):
            for entry in group.get(key, []):
                if not isinstance(entry, dict):
                    continue
                # Export-level HTTP status filter: a marked host keeps
                # its discovery fact in the diagnostic report but is
                # not part of the dashboard import.
                if not policy.host_allowed(entry):
                    continue
                host = extract_asset_host(str(entry.get("target", "")))
                if not host:
                    continue
                asset_type = "domain" if key == "domains" else "subdomain"
                host_id = add_asset(
                    host, asset_type, recon_asset_notes(str(entry.get("notes", "")), group),
                    status_code=httpx_status_code(entry),
                )
                host_ids[(host.lower(), asset_type)] = host_id
                # Bare-host fallback for the first registration: lookup
                # below prefers the type-aware id and falls back so a
                # host registered under one type only still links.
                host_ids.setdefault(host.lower(), host_id)
                if asset_type == "domain":
                    domain_ids[host.lower()] = host_id

    # Pass 2: relations and port bindings.
    unresolved_ports: List[Dict[str, Any]] = []
    for asset in assets:
        if asset["type"] != "ip":
            continue
        for port in asset.get("ports", []):
            if port["state"] != "open":
                unresolved_ports.append({"assetId": asset["id"], "port": port["port"],
                                         "protocol": port["protocol"], "state": port["state"]})
    for index, group in enumerate(groups):
        ip_id = ip_ids.get(index, 0)
        if not ip_id:
            continue
        # Duplicate groups can share an IP. Use the globally merged ports
        # so every binding refers to a port actually owned by that asset.
        ports = assets[ip_id - 1].get("ports", [])
        for key in ("domains", "subdomains"):
            for entry in group.get(key, []):
                if not isinstance(entry, dict):
                    continue
                if not policy.host_allowed(entry):
                    continue
                host = extract_asset_host(str(entry.get("target", "")))
                if not host:
                    continue
                # Type-aware lookup: a host registered both as domain
                # and as subdomain must link each group to its own asset,
                # never both to whichever was registered last.
                asset_type = "domain" if key == "domains" else "subdomain"
                host_id = host_ids.get((host.lower(), asset_type))
                if host_id is None:
                    host_id = host_ids.get(host.lower())
                if host_id is None:
                    continue
                if key == "subdomains":
                    parent_id = find_parent_domain_id(host, domain_ids)
                    if parent_id is not None:
                        relations.append(recon_relation(parent_id, host_id, "HAS_SUBDOMAIN"))
                relations.append(recon_relation(ip_id, host_id, "HOSTS"))
                append_host_port_bindings(bindings, host_id, ip_id, ports)

    for item in report.get("unresolved-assets", []):
        if not isinstance(item, dict):
            continue
        target = str(item.get("target", "")).strip()
        asset_type = str(item.get("target-type", "")).strip()
        if target and asset_type in {"domain", "subdomain"} and policy.host_allowed(item):
            host_id = add_asset(target, asset_type, str(item.get("notes", "")), status_code=httpx_status_code(item))
            host_ids.setdefault(target.lower(), host_id)

    # The final URL report already contains filtered, observed HTTP evidence.
    # Do not perform requests or manufacture DNS/port observations at export.
    if url_report is not None:
        host_ip_bindings: Dict[int, List[Dict[str, Any]]] = {}
        for binding in bindings:
            host_ip_bindings.setdefault(binding["assetId"], []).append(binding)
        for row in url_report.get("urls", []):
            if not isinstance(row, dict) or not isinstance(row.get("url"), str):
                continue
            url = canonical_url(row["url"])
            if not url:
                continue
            parts = urlsplit(url)
            if parts.scheme not in {"http", "https"} or policy.host_denied({"target": url}):
                continue
            codes = sorted({code for code in row.get("status-codes", [])
                            if type(code) is int and 100 <= code <= 599 and code != 404})
            if not codes:
                continue
            notes = "Observed HTTP status: " + ", ".join(map(str, codes))
            if row.get("query-redacted"):
                notes += " | query redacted"
            url_id = add_asset(url, "url", notes, status_code=codes[0])
            host_id = host_ids.get((parts.hostname or "").lower())
            if host_id is None:
                continue  # no confirmed parent; retain the standalone URL
            relations.append(recon_relation(host_id, url_id, "HAS_URL"))
            port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
            for binding in host_ip_bindings.get(host_id, []):
                if binding["port"] == port and binding["protocol"] == "tcp":
                    bindings.append({"assetId": url_id, "ipAssetId": binding["ipAssetId"],
                                     "port": port, "protocol": "tcp", "bindingSource": "URL_INFERRED"})

    return {"assets": assets, "relations": normalize_primary_relations(relations), "portBindings": unique_dicts(bindings), "unresolvedPorts": unresolved_ports}


def recon_ports_from_group(group: Dict[str, Any]) -> List[Dict[str, Any]]:
    ports: List[Dict[str, Any]] = []
    for record in group.get("result-ports", []):
        if not isinstance(record, dict) or type(record.get("port")) is not int or not 0 <= record["port"] <= 65535:
            continue
        protocol = str(record.get("protocol") or "tcp").strip().lower()
        if protocol not in {"tcp", "udp"}:
            continue  # original observation remains in the diagnostic report
        state = str(record.get("status") or "unknown").strip().lower()
        item: Dict[str, Any] = {
            "port": record["port"],
            "protocol": protocol,
            "state": state if state in {"open", "closed", "filtered", "unknown"} else "unknown",
        }
        for key, limit in (("service", 160), ("version", 120), ("notes", 2000)):
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                item[key] = value.strip()[:limit]
        ports.append(item)
    return merge_recon_ports(ports)


def merge_recon_ports(ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # One record per IP port/protocol. Conflict resolution is deterministic:
    # explicit state precedence (open > filtered > unknown > closed) wins
    # over input order; ties keep the first observation.
    precedence = {"open": 0, "filtered": 1, "unknown": 2, "closed": 3}
    unique: Dict[Tuple[int, str], Dict[str, Any]] = {}
    for item in ports:
        key = (item["port"], item["protocol"])
        previous = unique.get(key)
        if previous is None or precedence[item["state"]] < precedence[previous["state"]]:
            unique[key] = item
    return sorted(unique.values(), key=lambda item: (item["port"], item["protocol"]))


def recon_relation(parent_id: int, child_id: int, relation_type: str) -> Dict[str, Any]:
    return {"parentAssetId": parent_id, "childAssetId": child_id, "relationType": relation_type, "isPrimary": True}


def append_host_port_bindings(bindings: List[Dict[str, Any]], asset_id: int, ip_id: int, ports: List[Dict[str, Any]]) -> None:
    # Port bindings represent services that are actually reachable on a related IP.
    # Filtered/unknown ports remain on the IP asset, but are not copied to every host.
    for port in ports:
        if str(port.get("state", "")).lower() != "open":
            continue
        bindings.append({"assetId": asset_id, "ipAssetId": ip_id, "port": port["port"], "protocol": port.get("protocol", "tcp"), "bindingSource": "MANUAL"})


def httpx_status_code(asset_entry: Dict[str, Any]) -> Optional[int]:
    records = asset_entry.get("result-httpx", [])
    if not isinstance(records, list):
        return None
    for record in records:
        if not isinstance(record, dict):
            continue
        value = record.get("status-code")
        if isinstance(value, int) and 100 <= value <= 599:
            return value
        if isinstance(value, str) and value.isdigit():
            parsed = int(value)
            if 100 <= parsed <= 599:
                return parsed
    return None


def find_parent_domain_id(host: str, domain_ids: Dict[str, int]) -> Optional[int]:
    """Longest proper suffix that exists as a confirmed domain asset.

    The map is global across IP groups; candidates are registered-domain
    assets only, matching the import contract (HAS_SUBDOMAIN parents are
    domain-type assets).
    """
    host = host.strip().lower()
    candidates = [candidate for candidate in domain_ids if host.endswith(f".{candidate}")]
    if not candidates:
        return None
    parent = max(candidates, key=lambda value: (len(value), -domain_ids[value]))
    return domain_ids[parent]


def normalize_primary_relations(relations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate relations and pick isPrimary deterministically.

    For every child exactly one relation is primary: its HAS_SUBDOMAIN
    link when one exists, otherwise the HOSTS link from the lowest
    parent asset id. Input order never influences the outcome.
    """
    unique = unique_dicts(relations)
    by_child: Dict[int, List[Dict[str, Any]]] = {}
    for relation in unique:
        by_child.setdefault(int(relation.get("childAssetId", 0)), []).append(relation)
    for child_relations in by_child.values():
        has_sub = [relation for relation in child_relations if relation.get("relationType") == "HAS_SUBDOMAIN"]
        if has_sub:
            primary = min(has_sub, key=lambda relation: int(relation.get("parentAssetId", 0)))
        else:
            primary = min(child_relations, key=lambda relation: int(relation.get("parentAssetId", 0)))
        for relation in child_relations:
            relation["isPrimary"] = relation is primary
    return unique


def unique_dicts(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    result: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def serialize_ip_group(group: Dict[str, Any]) -> Dict[str, Any]:
    result = {
        "ip": group.get("ip"),
        "input-ip-assets": [serialize_direct_asset(item) for item in group.get("input-ip-assets", []) if isinstance(item, dict)],
        "domains": [serialize_httpx_asset(item) for item in group.get("domains", []) if isinstance(item, dict)],
        "subdomains": [serialize_httpx_asset(item) for item in group.get("subdomains", []) if isinstance(item, dict)],
        "result-cdncheck": group.get("result-cdncheck", []),
        "result-ports": group.get("result-ports", []),
    }
    return result


def serialize_direct_asset(item: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {"target": item.get("target")}
    origin = str(item.get("origin", "")).strip()
    if origin:
        result["origin"] = origin
    notes = item.get("notes")
    if isinstance(notes, str) and notes.strip():
        result["notes"] = notes.strip()
    return result


def serialized_httpx_records(records):
    if not isinstance(records, list):
        return records
    def redact(item):
        if not isinstance(item, dict):
            return item
        result = dict(item)
        for key in ("url", "requested-url", "location"):
            value = result.get(key)
            if isinstance(value, str):
                try:
                    result[key] = report_safe_url(value)
                except ValueError:
                    result[key] = "[invalid URL]"
        if isinstance(result.get("chain"), list):
            result["chain"] = [redact(row) for row in result["chain"]]
        return result
    return [redact(row) for row in records]


def serialize_httpx_asset(item: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {"target": item.get("target")}
    notes = item.get("notes")
    if isinstance(notes, str) and notes.strip():
        result["notes"] = notes.strip()
    result["result-httpx"] = serialized_httpx_records(item.get("result-httpx", []))
    availability = item.get("availability-status")
    if isinstance(availability, str) and availability:
        # Existence of the asset and availability of its HTTP service
        # are separate facts; diagnostics keep both.
        result["availability-status"] = availability
    observed_ips = item.get("observed-ips")
    if isinstance(observed_ips, list) and observed_ips:
        result["observed-ips"] = observed_ips
    httpx_error = item.get("httpx-error")
    if isinstance(httpx_error, dict) and httpx_error:
        result["httpx-error"] = httpx_error
    return result


def serialize_unresolved_asset(item: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "target": item.get("target"),
        "target-type": item.get("target-type"),
        "reason": item.get("reason"),
        "result-httpx": serialized_httpx_records(item.get("result-httpx", [])),
    }
    notes = item.get("notes")
    if isinstance(notes, str) and notes.strip():
        result["notes"] = notes.strip()
    return result


def serialize_unmapped_asset(item: Dict[str, Any]) -> Dict[str, Any]:
    result = serialize_unresolved_asset(item)
    target_ip = item.get("target-ip")
    if isinstance(target_ip, str) and target_ip.strip():
        result["target-ip"] = target_ip.strip()
    return result


def build_ip_group_map(ip_groups: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {str(group.get("ip")): group for group in ip_groups if isinstance(group, dict) and group.get("ip")}


def iter_httpx_assets(report: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for group in report.get("ips", []):
        if not isinstance(group, dict):
            continue
        for key in ("domains", "subdomains"):
            for asset in group.get(key, []):
                if not isinstance(asset, dict):
                    continue
                yield asset
