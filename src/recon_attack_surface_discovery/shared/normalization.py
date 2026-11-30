"""Value-level normalization shared across layers: domain syntax,
host/URL/IP candidate extraction and safe record reads.

These helpers are dependency-free value transforms used by discovery,
standardization, enrichment and graph modules alike; they live here so
those modules never import each other for utilities.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any, Dict, Optional

# A syntactically valid domain name: labels of letters/digits/hyphens,
# at least one dot, alphabetic TLD, total length <= 253.
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
# A bare IPv4/IPv6 prefix written as address/length.
IP_RANGE_RE = re.compile(r"^[0-9A-Fa-f:.]+/[0-9]{1,3}$")


def extract_asset_host(value: str) -> str:
    value = str(value).strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://", "//")):
        return extract_url_host(value)
    return value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().rstrip(".").lower()


def extract_url_host(value: str) -> str:
    value = str(value).strip()
    if not value:
        return ""
    parse_value = "https:" + value if value.startswith("//") else value
    if not parse_value.startswith(("http://", "https://")):
        parse_value = "https://" + parse_value
    parsed = urllib.parse.urlparse(parse_value)
    return (parsed.hostname or "").strip().rstrip(".").lower()


def record_bool(record: Dict[str, Any], key: str) -> bool:
    value = record.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return False


def normalize_ip_candidate(raw_value: str) -> Optional[str]:
    value = str(raw_value).strip().strip('"').strip("'")
    if not value:
        return None
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        value = parsed.hostname or value
    if value.startswith("[") and "]" in value:
        # Bracketed IPv6 literal, optionally with a port: keep only the
        # address inside the brackets ("[::1]:8080" -> "::1").
        value = value[1:value.index("]")]
    if ":" in value and value.count(":") == 1:
        left, right = value.rsplit(":", 1)
        if right.isdigit():
            value = left
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None

