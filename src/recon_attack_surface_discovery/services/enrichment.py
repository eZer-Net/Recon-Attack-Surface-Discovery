"""Enrichment parsing services.

Parsers and concise views for httpx, cdncheck and nmap tool output
(JSON, JSONL, XML). No process spawning and no network access: callers
feed raw tool output in, structured records come out.
"""

from __future__ import annotations

import ipaddress
import json
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.shared.normalization import normalize_ip_candidate, record_bool


def parse_nmap_xml(
    raw_text: str,
    *,
    include_closed: bool = False,
    expand_extraports: bool = False,
    requested_ports: Optional[set[int]] = None,
) -> List[Dict[str, Any]]:
    if not raw_text.strip():
        return []
    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError:
        return []

    results: List[Dict[str, Any]] = []
    scanned_ports = nmap_scanned_ports(root)
    if requested_ports:
        scanned_ports["tcp"] = set(requested_ports)

    for host_el in root.findall("host"):
        ports_parent = host_el.find("ports")
        if ports_parent is None:
            continue

        explicit_by_protocol: Dict[str, set[int]] = {}
        for port_el in ports_parent.findall("port"):
            state_el = port_el.find("state")
            if state_el is None:
                continue
            raw_state = (state_el.attrib.get("state") or "").strip().lower()
            state = normalize_nmap_port_state(raw_state, include_closed=include_closed)
            try:
                port = int(port_el.attrib.get("portid", "0"))
            except ValueError:
                continue
            protocol = (port_el.attrib.get("protocol") or "tcp").strip().lower()
            explicit_by_protocol.setdefault(protocol, set()).add(port)
            if state is None:
                continue
            item: Dict[str, Any] = {"port": port, "protocol": protocol, "status": state}
            service_el = port_el.find("service")
            if service_el is not None:
                service_name = pick_service_name(service_el)
                version_text = build_service_version(service_el)
                if service_name and service_name.lower() not in {"unknown", "tcpwrapped"}:
                    item["service"] = service_name
                if version_text:
                    item["version"] = version_text
            results.append(item)

        for extra_el in ports_parent.findall("extraports"):
            raw_state = (extra_el.attrib.get("state") or "").strip().lower()
            state = normalize_nmap_port_state(raw_state, include_closed=include_closed)
            if state is None:
                continue
            try:
                count = int(extra_el.attrib.get("count", "0"))
            except ValueError:
                count = 0
            if count <= 0:
                continue

            if expand_extraports and len(ports_parent.findall("extraports")) == 1:
                # Selected/custom profiles are intentionally small. Reconstruct
                # only the actually requested ports so every selected port gets
                # an explicit Recon state without ever expanding a full -p- scan.
                omitted = [(protocol, port) for protocol, selected in scanned_ports.items()
                           for port in sorted(selected - explicit_by_protocol.get(protocol, set()))]
                if len(omitted) == count:
                    for protocol, port in omitted:
                        results.append({"port": port, "protocol": protocol, "status": state})
                    continue

            # Full scans keep mass states as one compact diagnostic record.
            results.append({
                "summary": True,
                "status": state,
                "raw-state": raw_state or state,
                "count": count,
            })
    return results


def nmap_scanned_ports(root: ET.Element) -> Dict[str, set[int]]:
    scanned: Dict[str, set[int]] = {}
    for scaninfo in root.findall("scaninfo"):
        protocol = (scaninfo.attrib.get("protocol") or "tcp").strip().lower()
        services = (scaninfo.attrib.get("services") or "").strip()
        if not services:
            continue
        scanned.setdefault(protocol, set()).update(expand_nmap_port_spec(services))
    return scanned


def expand_nmap_port_spec(value: str) -> set[int]:
    ports: set[int] = set()
    for token in str(value or "").split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            try:
                start_port = int(start_text)
                end_port = int(end_text)
            except ValueError:
                continue
            if 0 <= start_port <= end_port <= 65535:
                ports.update(range(start_port, end_port + 1))
            continue
        try:
            port = int(token)
        except ValueError:
            continue
        if 0 <= port <= 65535:
            ports.add(port)
    return ports


def normalize_nmap_port_state(raw_state: str, *, include_closed: bool = False) -> Optional[str]:
    state = str(raw_state or "").strip().lower()
    if state == "open":
        return "open"
    if state == "filtered":
        return "filtered"
    if state == "closed":
        return "closed" if include_closed else None
    if state:
        return "unknown"
    return None


def pick_service_name(service_el: ET.Element) -> Optional[str]:
    product = (service_el.attrib.get("product") or "").strip()
    name = (service_el.attrib.get("name") or "").strip()
    tunnel = (service_el.attrib.get("tunnel") or "").strip()
    if product:
        return product
    if tunnel and name:
        return f"{tunnel}/{name}"
    if name:
        return name
    return None


def build_service_version(service_el: ET.Element) -> Optional[str]:
    pieces: List[str] = []
    version = (service_el.attrib.get("version") or "").strip()
    extrainfo = (service_el.attrib.get("extrainfo") or "").strip()
    ostype = (service_el.attrib.get("ostype") or "").strip()
    if version:
        pieces.append(version)
    if extrainfo:
        pieces.append(extrainfo)
    if ostype:
        pieces.append(ostype)
    return " | ".join(pieces) if pieces else None


def concise_nmap_ports(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    concise: List[Dict[str, Any]] = []
    seen: set[Tuple[Any, ...]] = set()
    for record in records:
        if record.get("summary") is True:
            item = {
                "summary": True,
                "status": str(record.get("status") or "unknown"),
                "raw-state": str(record.get("raw-state") or record.get("status") or "unknown"),
                "count": int(record.get("count") or 0),
            }
            notes = record.get("notes")
            if isinstance(notes, str) and notes.strip():
                item["notes"] = notes.strip()[:20000]
            if item["count"] <= 0:
                continue
        else:
            port = record.get("port")
            status = record.get("status")
            if port is None or not status:
                continue
            item = {"port": int(port), "protocol": str(record.get("protocol") or "tcp"), "status": str(status)}
            service = record.get("service")
            version = record.get("version")
            notes = record.get("notes")
            if isinstance(service, str) and service.strip():
                item["service"] = service.strip()
            if isinstance(version, str) and version.strip():
                item["version"] = version.strip()
            if isinstance(notes, str) and notes.strip():
                item["notes"] = notes.strip()[:20000]
        key_tuple = tuple((k, json.dumps(v, sort_keys=True, ensure_ascii=False)) for k, v in sorted(item.items()))
        if key_tuple not in seen:
            seen.add(key_tuple)
            concise.append(item)
    concise.sort(key=lambda x: (x.get("summary") is True, int(x.get("port", 0))))
    return concise


def parse_cdncheck_record(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    explicit_type = str(record.get("type", "")).strip().lower()
    if explicit_type in {"cdn", "cloud", "waf"}:
        entry: Dict[str, Any] = {"type": explicit_type}
        provider = first_text_value(record, ["value", "provider", "name", "matched", "response", f"{explicit_type}_name", f"{explicit_type}-name"])
        if provider:
            entry["provider"] = provider
        entries.append(entry)
        return entries

    for flag_key, entry_type, provider_keys in [
        ("cdn", "cdn", ["cdn-name", "cdn_name", "provider", "value", "response"]),
        ("cloud", "cloud", ["cloud-name", "cloud_name", "provider", "value", "response"]),
        ("waf", "waf", ["waf-name", "waf_name", "provider", "value", "response"]),
    ]:
        if not record_bool(record, flag_key):
            continue
        entry = {"type": entry_type}
        provider = first_text_value(record, provider_keys)
        if provider and provider.lower() not in {"true", "false"}:
            entry["provider"] = provider
        entries.append(entry)
    return entries


def concise_cdncheck_records(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    concise: List[Dict[str, Any]] = []
    seen: set[Tuple[Any, ...]] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        typed = parse_cdncheck_record(record)
        for item in typed:
            key_tuple = tuple((k, json.dumps(v, sort_keys=True, ensure_ascii=False)) for k, v in sorted(item.items()))
            if key_tuple not in seen:
                seen.add(key_tuple)
                concise.append(item)
    return concise


def concise_httpx_records(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    concise: List[Dict[str, Any]] = []
    seen: set[Tuple[Any, ...]] = set()
    for record in records:
        final_url = record.get("final_url")
        requested_url = record.get("url")
        item: Dict[str, Any] = {
            "url": final_url if isinstance(final_url, str) and final_url.strip() else requested_url,
            "status-code": record.get("status_code"),
        }
        if httpx_has_redirect(record):
            item["redirect"] = True
            if isinstance(requested_url, str) and requested_url.strip() and requested_url != item["url"]:
                item["requested-url"] = requested_url
            location = record.get("location")
            if isinstance(location, str) and location.strip():
                item["location"] = location.strip()
            chain = httpx_redirect_chain(record)
            if chain:
                item["chain"] = chain
        item = {key: value for key, value in item.items() if value not in (None, "", [], {})}
        if not item:
            continue
        key_tuple = tuple((k, json.dumps(v, sort_keys=True, ensure_ascii=False)) for k, v in sorted(item.items()))
        if key_tuple not in seen:
            seen.add(key_tuple)
            concise.append(item)
    return concise


def httpx_redirect_chain(record: Dict[str, Any], limit: int = 10) -> List[Dict[str, Any]]:
    """Compact redirect chain: status and URL of every hop, bounded."""
    raw_chain = record.get("chain")
    chain: List[Dict[str, Any]] = []
    if isinstance(raw_chain, list):
        for hop in raw_chain[:limit]:
            if not isinstance(hop, dict):
                continue
            hop_url = hop.get("url")
            entry: Dict[str, Any] = {}
            if isinstance(hop_url, str) and hop_url.strip():
                entry["url"] = hop_url.strip()
            status = hop.get("status_code")
            if isinstance(status, int) and 100 <= status <= 599:
                entry["status-code"] = status
            if entry:
                chain.append(entry)
    return chain


def httpx_has_redirect(record: Dict[str, Any]) -> bool:
    chain_status_codes = record.get("chain_status_codes")
    if isinstance(chain_status_codes, list) and len(chain_status_codes) > 1:
        return True

    chain = record.get("chain")
    if isinstance(chain, list) and len(chain) > 1:
        return True

    final_url = str(record.get("final_url") or "").strip()
    base_url = str(record.get("url") or "").strip()
    if final_url and base_url and final_url != base_url:
        return True

    return False


def httpx_observed_ips(records: List[Dict[str, Any]]) -> List[str]:
    """IPs observed by httpx during the probe, independent of DNS results."""
    result: List[str] = []
    seen: set[str] = set()
    for record in records:
        host_ip = record.get("host_ip")
        if not isinstance(host_ip, str) or not host_ip.strip():
            continue
        normalized = normalize_ip_candidate(host_ip)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def first_httpx_host_ip(records: List[Dict[str, Any]]) -> Optional[str]:
    addresses = httpx_observed_ips(records)
    return addresses[0] if addresses else None


def first_text_value(record: Dict[str, Any], keys: List[str]) -> Optional[str]:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def parse_jsonl(raw_text: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
    return records


def merge_nmap_discovery_and_services(
    discovery: List[Dict[str, Any]], services: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    service_index = {
        (record.get("port"), record.get("protocol", "tcp")): record
        for record in services if isinstance(record, dict) and isinstance(record.get("port"), int)
    }
    merged: List[Dict[str, Any]] = []
    for record in discovery:
        item = dict(record)
        detail = service_index.get((record.get("port"), record.get("protocol", "tcp")))
        if detail:
            for key in ("service", "version"):
                value = detail.get(key)
                if value not in (None, ""):
                    item[key] = value
        merged.append(item)
    return concise_nmap_ports(merged)


def is_ipv6_target(value: str) -> bool:
    try:
        parsed_ip = ipaddress.ip_address(value)
        return parsed_ip.version == 6
    except ValueError:
        pass

    try:
        parsed_network = ipaddress.ip_network(value, strict=False)
        return parsed_network.version == 6
    except ValueError:
        return False


def empty_cdncheck_record() -> Dict[str, Any]:
    return {"type": "null", "provider": "null"}


def should_skip_ports_for_cdn(cdn_records: List[Dict[str, Any]]) -> bool:
    return first_cdn_reason(cdn_records) is not None


def has_cdn_detection(cdn_records: List[Dict[str, Any]]) -> bool:
    return first_cdn_reason(cdn_records) is not None


def first_cdn_reason(cdn_records: List[Dict[str, Any]]) -> Optional[str]:
    for record in cdn_records:
        record_type = str(record.get("type", "")).strip().lower()
        if record_type not in {"cdn", "cloud", "waf"}:
            continue
        provider = str(record.get("provider", "")).strip()
        if provider:
            return f"{record_type} detected: {provider}"
        return f"{record_type} detected"
    return None


def stderr_tail(stderr: Any, limit: int = 400) -> str:
    text = str(stderr or "").strip()
    if not text:
        return ""
    return text[-limit:]
