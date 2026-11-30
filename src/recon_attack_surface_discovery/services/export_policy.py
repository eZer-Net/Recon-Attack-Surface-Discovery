"""Dashboard admission, distinct from discovery and network permissions."""
from __future__ import annotations
from typing import Any, Dict
from recon_attack_surface_discovery.shared.normalization import extract_asset_host


class ExportPolicy:
    """Never publish an explicitly denied host as company infrastructure.

    The original report remains unchanged and retains every observation.
    An unknown relationship is not classified as a contractor or integration
    by this policy.
    """
    def __init__(self, report: Dict[str, Any]):
        admissions = report.get("scope-admissions", {})
        denied = admissions.get("httpx-denied", []) if isinstance(admissions, dict) else []
        self.denied_hosts = {extract_asset_host(str(value)).lower().rstrip(".") for value in denied if value}

    def host_denied(self, entry: Dict[str, Any]) -> bool:
        if entry.get("reason") == "outside-target-scope":
            return True
        host = extract_asset_host(str(entry.get("target", "")))
        return bool(host and host.lower().rstrip(".") in self.denied_hosts)

    def host_allowed(self, entry: Dict[str, Any]) -> bool:
        return not entry.get("status-filtered") and not self.host_denied(entry)

    def group_allowed(self, group: Dict[str, Any]) -> bool:
        hosts = [entry for key in ("domains", "subdomains") for entry in group.get(key, []) if isinstance(entry, dict)]
        # Preserve the existing standalone IP and HTTP-status semantics. Drop
        # a group only when its only linked hosts were explicitly denied.
        if not hosts or any(not self.host_denied(entry) for entry in hosts):
            return True
        return any(isinstance(entry, dict) and entry.get("origin") == "user-input"
                   for entry in group.get("input-ip-assets", []))
