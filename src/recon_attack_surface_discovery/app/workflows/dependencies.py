"""Explicit application composition contract, one bundle per workflow."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable
from recon_attack_surface_discovery.shared.contracts import BlockFactory, BlockWriter


@dataclass(frozen=True)
class WorkflowDependencies:
    block_factory: BlockFactory
    block_writer: BlockWriter
    httpx_workers: Callable[[], int]
    cdncheck_workers: Callable[[], int]
    ports_workers: Callable[[], int]
    web_discovery_factory: Callable[..., Any]
    command_runner: Callable[..., Any]
    ensure_directories: Callable[[], None]
    install_signal_handlers: Callable[[], None]
    pipeline_view: Any = None
