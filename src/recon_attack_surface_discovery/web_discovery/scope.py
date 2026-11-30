"""Scope: the single permission authority for Web Discovery network access.

A textual mention of a host or IP is never a permission to connect. Only
URLs classified as allowed by this module are fetched; everything else is
stored as an observation. DNS verification guards against rebinding and
blocks unresolved local/service addresses for discovered (non-seed) hosts.
"""
from __future__ import annotations

import ipaddress
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.web_discovery import normalization
from recon_attack_surface_discovery.shared.net import resolve_addresses

Resolver = Callable[[str], List[str]]


def default_resolver(host: str) -> List[str]:
    """Resolve a host to every IPv4/IPv6 address via the system resolver.

    Bounded: a black-holed resolver must not stall the crawl, so the
    lookup waits at most ``DEFAULT_RESOLVE_TIMEOUT`` seconds and degrades
    to "unresolved" (which the scope guard already handles)."""
    return resolve_addresses(host)


@dataclass(frozen=True)
class UrlDecision:
    status: str  # allowed | external | bad-scheme | bad-port | credentials | invalid | websocket
    url: Optional[str] = None
    reason: str = ""


@dataclass(frozen=True)
class HostCheck:
    ok: bool
    addresses: List[str] = field(default_factory=list)
    connect_host: str = ""
    reason: str = ""
    restricted_blocked: List[str] = field(default_factory=list)


class ScopeGuard:
    """Boundary-aware scope for one target domain."""

    def __init__(
        self,
        target_domain: str,
        resolver: Optional[Resolver] = None,
        allowed_ports: Optional[Dict[str, Any]] = None,
        dns_cache_ttl: float = 300.0,
        host_membership: Optional[Callable[[str], bool]] = None,
    ):
        self.target_domain = normalization.normalize_host(target_domain)
        self.resolver: Resolver = resolver or default_resolver
        self.allowed_ports = self._normalize_ports(allowed_ports)
        # Optional external membership authority (dependency injection):
        # the pipeline's central TargetScope. When absent, the built-in
        # boundary computation below is used (same semantics).
        self._host_membership = host_membership
        # Verified DNS answers expire: a long discovery run must not trust
        # one resolution forever. Keyed by (host, trusted) so a seed
        # verification is never served to a discovered (untrusted) host.
        self.dns_cache_ttl = dns_cache_ttl
        self._host_cache: Dict[Tuple[str, bool], Tuple[float, HostCheck]] = {}

    @staticmethod
    def _normalize_ports(allowed_ports: Optional[Dict[str, Any]]) -> Dict[str, set[int]]:
        normalized: Dict[str, set[int]] = {"http": {80}, "https": {443}}
        if not allowed_ports:
            return normalized
        for scheme, value in allowed_ports.items():
            key = str(scheme).lower()
            if isinstance(value, (set, frozenset, list, tuple)):
                normalized[key] = {int(port) for port in value}
            else:
                normalized[key] = {int(value)}
        return normalized

    def port_allowed(self, scheme: str, port: Optional[int]) -> bool:
        return port in self.allowed_ports.get(scheme, set())

    # ----------------------------------------------------------------- URLs

    def classify_url(self, raw_url: str, base: Optional[str] = None) -> UrlDecision:
        canonical = normalization.canonical_url(raw_url, base)
        if canonical is None:
            # Distinguish a websocket observation and embedded credentials
            # from a broken value.
            stripped = str(raw_url).strip()
            lowered = stripped.lower()
            if lowered.startswith(("ws://", "wss://")):
                return UrlDecision("websocket", normalization.report_safe_url(stripped), "websocket-reference")
            if "://" in stripped:
                try:
                    raw_parts = urllib.parse.urlsplit(stripped)
                except ValueError:
                    raw_parts = None
                if raw_parts is not None and (raw_parts.username or raw_parts.password) and raw_parts.scheme in ("http", "https"):
                    return UrlDecision("credentials", None, "embedded-credentials")
            return UrlDecision("invalid", None, "not-a-fetchable-url")
        parts = urllib.parse.urlsplit(canonical)
        host = normalization.normalize_host(parts.hostname)
        if parts.username or parts.password:
            return UrlDecision("credentials", None, "embedded-credentials")
        if parts.scheme not in ("http", "https"):
            return UrlDecision("websocket" if parts.scheme in ("ws", "wss") else "bad-scheme", canonical, "scheme-not-fetchable")
        if not self.host_in_scope(host):
            return UrlDecision("external", canonical, "outside-target-scope")
        port = parts.port
        if port is not None and not self.port_allowed(parts.scheme, port):
            return UrlDecision("bad-port", canonical, f"port {port} not allowed for {parts.scheme}")
        return UrlDecision("allowed", canonical, "in-scope")

    def host_in_scope(self, raw_host: str) -> bool:
        """Exact match or subdomain of the target with a boundary check:
        api.example.com is in scope, notexample.com is not. The decision
        is delegated to the injected membership authority when one was
        provided (the pipeline's central TargetScope)."""
        host = normalization.normalize_host(raw_host)
        if not host:
            return False
        if self._host_membership is not None:
            return bool(self._host_membership(host))
        target = self.target_domain
        if not target:
            return False
        return host == target or host.endswith("." + target)

    # ---------------------------------------------------------------- hosts

    def verify_host(self, raw_host: str, *, trusted: bool = False) -> HostCheck:
        """DNS verification before any connection.

        - double resolution with comparison: a mismatch is treated as a
          suspected DNS rebinding and blocks the host;
        - restricted (local/service) addresses are excluded from connection
          candidates for discovered hosts; trusted seeds (the user's own
          target) may connect to restricted addresses;
        - answers are cached per (host, trusted) for ``dns_cache_ttl``
          seconds (a non-positive TTL disables caching).
        """
        host = normalization.normalize_host(raw_host)
        key = (host, bool(trusted))
        cached = self._host_cache.get(key)
        if cached is not None:
            stored_at, check = cached
            if self.dns_cache_ttl > 0 and (time.monotonic() - stored_at) < self.dns_cache_ttl:
                return check
            self._host_cache.pop(key, None)
        check = self._resolve_and_verify(host, trusted=trusted)
        self._host_cache[key] = (time.monotonic(), check)
        return check

    def _resolve_and_verify(self, host: str, *, trusted: bool) -> HostCheck:
        first = self.resolver(host)
        second = self.resolver(host)
        if not first:
            return HostCheck(False, reason="dns-not-resolved")
        if set(first) != set(second):
            return HostCheck(False, reason="dns-rebinding-suspected")
        restricted: List[str] = []
        allowed_addresses: List[str] = []
        for address in first:
            if self.is_restricted_address(address) and not trusted:
                restricted.append(address)
                continue
            allowed_addresses.append(address)
        if not allowed_addresses:
            return HostCheck(
                False,
                addresses=first,
                reason="restricted-address",
                restricted_blocked=restricted,
            )
        connect_host = self._connect_address(host, allowed_addresses)
        return HostCheck(True, addresses=allowed_addresses, connect_host=connect_host, restricted_blocked=restricted)

    def _connect_address(self, host: str, addresses: List[str]) -> str:
        """Prefer an IPv4 public address for the first connection attempt."""
        for address in addresses:
            try:
                if ipaddress.ip_address(address).version == 4:
                    return address
            except ValueError:
                continue
        return addresses[0]

    def is_restricted_address(self, raw_address: str) -> bool:
        """Loopback, private, link-local, reserved, multicast and unspecified
        ranges for IPv4 and IPv6."""
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError:
            return True
        checks = (
            address.is_loopback,
            address.is_private,
            address.is_link_local,
            address.is_multicast,
            address.is_reserved,
            address.is_unspecified,
        )
        return any(checks)
