"""Application composition root: concrete collaborators live here."""
from __future__ import annotations

from functools import partial
from typing import Optional

from recon_attack_surface_discovery.app.workflows.dependencies import WorkflowDependencies
from recon_attack_surface_discovery.app.workflows.recon import PipelineOrchestratorService
from recon_attack_surface_discovery.infrastructure.configuration import get_cdncheck_workers, get_httpx_workers, get_ports_workers
from recon_attack_surface_discovery.infrastructure.events import EventBus
from recon_attack_surface_discovery.infrastructure.runtime import install_signal_handlers, run_command
from recon_attack_surface_discovery.infrastructure.workspace import ensure_directories
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.tool_service import ToolService
from recon_attack_surface_discovery.ui import Spinner
from recon_attack_surface_discovery.ui.adapter import ConsoleAdapter
from recon_attack_surface_discovery.ui.scan_view import CompactPipelineView
from recon_attack_surface_discovery.web_discovery import WebDiscoveryService


def build_event_bus() -> EventBus:
    return EventBus()


def build_dependencies() -> WorkflowDependencies:
    view = CompactPipelineView()
    return WorkflowDependencies(
        block_factory=view.block, block_writer=view.write, pipeline_view=view,
        httpx_workers=get_httpx_workers, cdncheck_workers=get_cdncheck_workers,
        ports_workers=get_ports_workers, web_discovery_factory=WebDiscoveryService, command_runner=run_command,
        ensure_directories=ensure_directories, install_signal_handlers=install_signal_handlers,
    )


def build_orchestrator(
    input_service: Optional[InputService] = None,
    tool_service: Optional[ToolService] = None,
    events: Optional[EventBus] = None,
    dependencies: Optional[WorkflowDependencies] = None,
) -> PipelineOrchestratorService:
    """Create fresh per-run collaborators; no global orchestrator instance."""
    display = ConsoleAdapter()
    return PipelineOrchestratorService(
        input_service=input_service if input_service is not None else InputService(display=display),
        tool_service=tool_service if tool_service is not None else ToolService(
            display=display, command_runner=partial(run_command, progress_factory=Spinner),
        ),
        events=events if events is not None else build_event_bus(),
        dependencies=dependencies if dependencies is not None else build_dependencies(),
    )
