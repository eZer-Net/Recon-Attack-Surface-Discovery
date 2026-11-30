"""Dashboard source notes: pure formatting, independent of graph and discovery."""
from __future__ import annotations
from typing import Any, Dict, List


def first_group_ip_notes(group: Dict[str, Any]) -> str:
    for item in group.get("input-ip-assets", []):
        if isinstance(item, dict) and isinstance(item.get("notes"), str) and item["notes"].strip():
            return item["notes"].strip()
    return ""



def recon_asset_notes(raw_notes: str, group: Dict[str, Any]) -> str:
    found = recon_found_sources(raw_notes)
    status = recon_infrastructure_status(group)
    return f"found: {found} | status: {status}"


def recon_found_sources(raw_notes: str) -> str:
    parts = [part.strip() for part in str(raw_notes or "").split(";") if part.strip()]
    ignored = {"theHarvester", "certificate-transparency", "dns-bruteforce", "wildcard-dns"}
    normalized: List[str] = []
    for part in parts:
        if part in ignored:
            continue
        display = {
            "Certificate Transparency": "Certificate Transparency (crt.sh)",
            "DNS bruteforce": "Gobuster DNS bruteforce",
            "web-discovery": "Web Discovery",
        }.get(part, part)
        if display not in normalized:
            normalized.append(display)
    return ", ".join(normalized) if normalized else "pipeline discovery"



def recon_infrastructure_status(group: Dict[str, Any]) -> str:
    records = group.get("result-cdncheck", [])
    if isinstance(records, list):
        for record in records:
            if not isinstance(record, dict):
                continue
            record_type = str(record.get("type", "")).strip().lower()
            if record_type not in {"cdn", "cloud", "waf"}:
                continue
            provider = str(record.get("provider", "")).strip()
            if provider and provider.lower() != "null":
                return provider.replace("-", " ").title()
            return record_type.upper() if record_type == "waf" else record_type.title()
    # No CDNCheck detection does not mean on-premises: without an
    # explicit result the infrastructure status is Unknown.
    return "Unknown"



def recon_ip_notes(group: Dict[str, Any]) -> str:
    """Preserve the existing source note, adding the actual skip reason."""
    base = recon_asset_notes(first_group_ip_notes(group), group)
    for record in group.get("result-ports", []):
        if isinstance(record, dict) and record.get("status") == "not-scanned":
            reason = str(record.get("reason") or "not performed").strip()[:500]
            return f"{base} | port scan: not performed | reason: {reason}"
    return base
