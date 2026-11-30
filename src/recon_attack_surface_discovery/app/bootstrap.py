"""Bootstrap: launchers for the recon workflow.

``main(argv)`` is the single entry point used by ``app.py``,
``src/pipeline.py`` and ``python -m recon_attack_surface_discovery.app``.
"""
from __future__ import annotations

from typing import List, Optional

from recon_attack_surface_discovery.app.wiring import build_orchestrator


def main(argv: Optional[List[str]] = None) -> int:
    orchestrator = build_orchestrator()
    return orchestrator.console_main(argv)
