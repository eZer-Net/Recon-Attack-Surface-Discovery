"""Bounded system-resolver lookups.

``socket.getaddrinfo`` has no timeout parameter: against a black-holed
resolver it can block the caller indefinitely. The standard-library-safe
mitigation is to run the lookup in a daemon thread and wait with a
deadline. The daemon thread never keeps the interpreter alive, and the
caller degrades to "unresolved" when the deadline passes — a slow answer
is treated the same as no answer, which every consumer already handles.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
from typing import List

DEFAULT_RESOLVE_TIMEOUT = 10.0


def resolve_addresses(host: str, timeout: float = DEFAULT_RESOLVE_TIMEOUT) -> List[str]:
    """Every IPv4/IPv6 address for ``host`` via the system resolver.

    Returns an empty list when the lookup fails, the name does not
    resolve, or the deadline passes. The worker keeps the lookup result
    in a private box: a late completion after a timeout can never mutate
    a list that was already returned to the caller.
    """
    if not isinstance(host, str) or not host.strip():
        return []
    box: List[List[str]] = []
    done = threading.Event()

    def _lookup() -> None:
        addresses: List[str] = []
        seen: set[str] = set()
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except Exception:
            done.set()
            return
        for info in infos:
            raw = info[4][0] if info and len(info) > 4 and info[4] else None
            if not isinstance(raw, str) or not raw:
                continue
            try:
                address = str(ipaddress.ip_address(raw))
            except ValueError:
                continue
            if address not in seen:
                seen.add(address)
                addresses.append(address)
        box.append(addresses)
        done.set()

    worker = threading.Thread(target=_lookup, name=f"resolve-{host}", daemon=True)
    worker.start()
    if done.wait(timeout) and box:
        return list(box[0])
    return []
