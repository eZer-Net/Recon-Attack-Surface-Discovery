"""Unified scope policy for every network component.

One boundary-aware membership authority for the whole pipeline: the
orchestrator's admission decisions (HTTPX targets, DNS candidates) and
the web-discovery ScopeGuard all consult the same ``TargetScope``
instance, so a host decision can never diverge between components.

Discovering an address, reaching it, and being permitted to research it
stay separate characteristics — this package only decides membership of
the user's target scope and records every denial as diagnostics.
"""
from recon_attack_surface_discovery.services.scope.target_scope import (  # noqa: F401
    ScopeDenial,
    TargetScope,
)

__all__ = [
    "ScopeDenial",
    "TargetScope",
]
