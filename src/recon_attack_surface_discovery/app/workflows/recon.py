from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.infrastructure.events import EventBus
from recon_attack_surface_discovery.infrastructure import run_journal
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.scope import TargetScope
from recon_attack_surface_discovery.services.tool_service import ToolService
from recon_attack_surface_discovery.web_discovery.contracts import Seed, WebDiscoveryPolicy, WebDiscoveryResult
from recon_attack_surface_discovery.web_discovery.service import WebDiscoveryService
from recon_attack_surface_discovery.ui import LiveBlock, print_block
from recon_attack_surface_discovery.shared.models import RunConfig
from recon_attack_surface_discovery.infrastructure.configuration import get_cdncheck_workers, get_httpx_workers, get_ports_workers
from recon_attack_surface_discovery.infrastructure.workspace import ensure_directories
from recon_attack_surface_discovery.infrastructure.runtime import install_signal_handlers, run_command


from recon_attack_surface_discovery.services.discovery import passive as recon_passive
from recon_attack_surface_discovery.services.discovery import active_dns as recon_active_dns
from recon_attack_surface_discovery.services import standardization as recon_standardization
from recon_attack_surface_discovery.services import enrichment as recon_enrichment
from recon_attack_surface_discovery.services import graph as recon_graph
from recon_attack_surface_discovery.services import reporting as recon_reporting
from recon_attack_surface_discovery.app import cli
from recon_attack_surface_discovery.app.workflows.dependencies import WorkflowDependencies


from recon_attack_surface_discovery.app.workflows import console_session as impl_console_session
from recon_attack_surface_discovery.app.workflows import pipeline as impl_pipeline
from recon_attack_surface_discovery.services.discovery import passive_stage as impl_passive_stage
from recon_attack_surface_discovery.services.discovery import active_stage as impl_active_stage
from recon_attack_surface_discovery.services import standardization_stage as impl_standardization_stage
from recon_attack_surface_discovery.services import web_stage as impl_web_stage
from recon_attack_surface_discovery.services import enrichment_stage as impl_enrichment_stage
from recon_attack_surface_discovery.infrastructure import parallel as impl_parallel
from recon_attack_surface_discovery.infrastructure import process_progress as impl_process_progress
from recon_attack_surface_discovery.ui import views as impl_views


def _legacy_dependencies() -> WorkflowDependencies:
    """Late-bound defaults only for the historical direct constructor."""
    return WorkflowDependencies(
        block_factory=lambda *a, **kw: LiveBlock(*a, **kw),
        block_writer=lambda *a, **kw: print_block(*a, **kw),
        httpx_workers=lambda: get_httpx_workers(),
        cdncheck_workers=lambda: get_cdncheck_workers(),
        ports_workers=lambda: get_ports_workers(),
        web_discovery_factory=lambda *a, **kw: WebDiscoveryService(*a, **kw),
        command_runner=lambda *a, **kw: run_command(*a, **kw),
        ensure_directories=lambda: ensure_directories(),
        install_signal_handlers=lambda: install_signal_handlers(),
    )


class PipelineOrchestratorService:
    """Composition adapter for the independent stage implementations.

    Historical method names are retained for downstream callers and test doubles.
    """

    def __init__(
        self,
        input_service: Optional[InputService] = None,
        tool_service: Optional[ToolService] = None,
        events: Optional[EventBus] = None,
        dependencies: Optional[WorkflowDependencies] = None,
    ):
        self.input_service = input_service if input_service is not None else InputService()
        self.tool_service = tool_service if tool_service is not None else ToolService()
        self.dependencies = dependencies if dependencies is not None else _legacy_dependencies()
        self._wildcard_dns_cache: Dict[str, Any] = {"domain": None, "ips": []}
        # Web discovery session reused between stage 2 and the stage-3
        # supplement pass (shared budget, ledger and cookie jars).
        self._web_discovery_session: Optional[Any] = None
        # Latest live report reference: the console GracefulStop handler
        # persists this on Ctrl+C once the report exists at all.
        self._report: Optional[Dict[str, Any]] = None
        # One scope authority per run: every network component (orchestrator
        # admissions and the web-discovery ScopeGuard) consults it.
        self._target_scope = TargetScope("")
        # Structured synchronous events (diagnostics only; decisions stay
        # explicit return values). Snapshot lands in pipeline.json.
        self.events = events if events is not None else EventBus()

    def _emit(self, type: str, stage: Optional[str] = None, **detail: Any) -> None:
        """Emit one structured event; never affects pipeline decisions."""
        self.events.emit(type, stage=stage, **detail)
        run_journal.event(type, stage=stage, **detail)

    def console_main(self, argv: Optional[List[str]] = None) -> int:
        return impl_console_session.console_main(self, argv, print_block=self.dependencies.block_writer)

    def _console_main(self, argv: Optional[List[str]] = None) -> int:
        try:
            return impl_console_session._console_main(self, argv, ensure_directories=self.dependencies.ensure_directories, install_signal_handlers=self.dependencies.install_signal_handlers, print_block=self.dependencies.block_writer, view=self.dependencies.pipeline_view)
        finally:
            if self.dependencies.pipeline_view is not None:
                self.dependencies.pipeline_view.abort()


    def parse_cli_args(self, argv: List[str]) -> argparse.Namespace:
        """Delegated to app.cli (application layer owns the CLI surface)."""
        return cli.parse_cli_args(argv)

    def cli_config_requested(self, args: argparse.Namespace) -> bool:
        """Delegated to app.cli."""
        return cli.cli_config_requested(args)

    def run_config_from_cli(self, args: argparse.Namespace) -> RunConfig:
        """Delegated to app.cli."""
        return cli.run_config_from_cli(args, self.input_service)

    def parse_http_status_cli(self, raw: str) -> Optional[List[int]]:
        """Delegated to app.cli."""
        return cli.parse_http_status_cli(raw)

    def parse_seed_status_cli(self, raw: str) -> Optional[List[int]]:
        """Delegated to app.cli."""
        return cli.parse_seed_status_cli(raw)

    def run_pipeline(
        self,
        target_domain: str,
        tool_paths: Dict[str, str],
        run_config: RunConfig,
        output_path: Any,
        raw_harvester_base_path: Path,
        theharvester_api_sources: List[str],
    ) -> Dict[str, Any]:
        return impl_pipeline.run_pipeline(self, target_domain, tool_paths, run_config, output_path, raw_harvester_base_path, theharvester_api_sources, LiveBlock=self.dependencies.block_factory, get_cdncheck_workers=self.dependencies.cdncheck_workers, get_httpx_workers=self.dependencies.httpx_workers, get_ports_workers=self.dependencies.ports_workers, print_block=self.dependencies.block_writer, view=self.dependencies.pipeline_view)

    def run_active_dns_discovery_stage(
        self,
        report: Dict[str, Any],
        target_domain: str,
        run_config: RunConfig,
        output_path: Any,
        tool_paths: Dict[str, str],
        discovery_sources: Dict[str, List[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        return impl_active_stage.run_active_dns_discovery_stage(self, report, target_domain, run_config, output_path, tool_paths, discovery_sources, LiveBlock=self.dependencies.block_factory, get_httpx_workers=self.dependencies.httpx_workers)

    def port_scan_skip_reason(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.port_scan_skip_reason(*args, **kwargs)

    def print_pipeline_architecture(self, run_config: RunConfig) -> None:
        return impl_views.print_pipeline_architecture(run_config, print_block=self.dependencies.block_writer)

    def print_configuration_summary(self, target_domain: str, run_config: RunConfig) -> None:
        return impl_views.print_configuration_summary(target_domain, run_config, print_block=self.dependencies.block_writer)

    def run_certificate_transparency_stage(self, target_domain: str) -> List[Dict[str, Any]]:
        return impl_passive_stage.run_certificate_transparency_stage(self, target_domain, LiveBlock=self.dependencies.block_factory)

    def _fetch_certificate_transparency(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive._fetch_certificate_transparency(*args, **kwargs)

    def get_certificate_transparency_timeout(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.get_certificate_transparency_timeout(*args, **kwargs)

    def run_dns_bruteforce_stage(self, target_domain: str, gobuster_path: str, wordlist: Path) -> List[Dict[str, Any]]:
        return impl_active_stage.run_dns_bruteforce_stage(self, target_domain, gobuster_path, wordlist, LiveBlock=self.dependencies.block_factory, print_block=self.dependencies.block_writer)

    def detect_wildcard_dns(self, target_domain: str, probes: int = 3) -> List[str]:
        return impl_active_stage.detect_wildcard_dns(target_domain, probes)

    def count_wordlist_entries(self, *args: Any, **kwargs: Any):
        """Delegated to services (active_dns module)."""
        return recon_active_dns.count_wordlist_entries(*args, **kwargs)

    def format_duration(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.format_duration(*args, **kwargs)

    def merge_discovered_assets(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.merge_discovered_assets(*args, **kwargs)

    def unique_asset_records(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.unique_asset_records(*args, **kwargs)

    def apply_http_status_filter(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.apply_http_status_filter(*args, **kwargs)

    def run_theharvester_stage(
        self,
        target_domain: str,
        theharvester_path: str,
        raw_output_base_path: Path,
    ) -> Tuple[Dict[str, Any], Path, List[Dict[str, Any]], int]:
        return impl_passive_stage.run_theharvester_stage(self, target_domain, theharvester_path, raw_output_base_path, LiveBlock=self.dependencies.block_factory)

    def run_command_with_live_progress(
        self,
        command: List[str],
        cwd: Optional[Path],
        timeout: int,
        live_block: LiveBlock,
        label: str,
    ) -> subprocess.CompletedProcess[str]:
        return impl_process_progress.run_command_with_live_progress(self, command, cwd, timeout, live_block, label)

    def format_indeterminate_progress(self, label: str, elapsed: float, done: bool = False) -> str:
        return impl_views.format_indeterminate_progress(label, elapsed, done)

    def format_command(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.format_command(*args, **kwargs)

    def find_theharvester_output_json(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.find_theharvester_output_json(*args, **kwargs)

    def json_path_from_base(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.json_path_from_base(*args, **kwargs)

    def build_theharvester_command(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.build_theharvester_command(*args, **kwargs)

    def find_executable(self, name: str) -> Optional[str]:
        import shutil

        result = shutil.which(name)
        return result if result else None

    def get_theharvester_timeout(self) -> int:
        raw = os.environ.get("RECON_ATTACK_SURFACE_DISCOVERY_THEHARVESTER_TIMEOUT", "3600").strip()
        try:
            value = int(raw)
        except ValueError:
            value = 3600
        return max(value, 60)

    def load_or_create_theharvester_raw_json(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.load_or_create_theharvester_raw_json(*args, **kwargs)

    def build_theharvester_console_snapshot(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.build_theharvester_console_snapshot(*args, **kwargs)

    def build_theharvester_section(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.build_theharvester_section(*args, **kwargs)

    def summarize_theharvester_console_snapshot_file(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.summarize_theharvester_console_snapshot_file(*args, **kwargs)

    def parse_theharvester_console_sections(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.parse_theharvester_console_sections(*args, **kwargs)

    def build_normalized_theharvester_snapshot(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.build_normalized_theharvester_snapshot(*args, **kwargs)

    def get_raw_theharvester_payload(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.get_raw_theharvester_payload(*args, **kwargs)

    def get_normalized_theharvester_snapshot(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.get_normalized_theharvester_snapshot(*args, **kwargs)

    def summarize_theharvester_payload(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.summarize_theharvester_payload(*args, **kwargs)

    def convert_theharvester_json_to_assets(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.convert_theharvester_json_to_assets(*args, **kwargs)

    def collect_theharvester_url_observations(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_theharvester_url_observations(*args, **kwargs)

    def collect_theharvester_hosts(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_theharvester_hosts(*args, **kwargs)

    def collect_theharvester_ips(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_theharvester_ips(*args, **kwargs)

    def collect_theharvester_urls(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_theharvester_urls(*args, **kwargs)

    def collect_values_for_keys(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_values_for_keys(*args, **kwargs)

    def normalize_json_key(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.normalize_json_key(*args, **kwargs)

    def flatten_scalar_strings(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.flatten_scalar_strings(*args, **kwargs)

    def collect_all_scalar_strings(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.collect_all_scalar_strings(*args, **kwargs)

    def extract_urls_from_anywhere(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.extract_urls_from_anywhere(*args, **kwargs)

    def extract_emails_from_anywhere(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.extract_emails_from_anywhere(*args, **kwargs)

    def extract_ips_from_anywhere(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.extract_ips_from_anywhere(*args, **kwargs)

    def unique_preserve_order(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.unique_preserve_order(*args, **kwargs)

    def normalize_harvester_host_candidate(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.normalize_harvester_host_candidate(*args, **kwargs)

    def normalize_harvester_url_candidate(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.normalize_harvester_url_candidate(*args, **kwargs)

    def normalize_ip_candidate(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.normalize_ip_candidate(*args, **kwargs)

    def looks_like_domain(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.looks_like_domain(*args, **kwargs)

    def apply_theharvester_summary(self, *args: Any, **kwargs: Any):
        """Delegated to services (passive module)."""
        return recon_passive.apply_theharvester_summary(*args, **kwargs)

    def run_standardization_stage(
        self,
        raw_assets: List[Dict[str, Any]],
        run_config: RunConfig,
        output_path: Any,
        target_domain: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], List[Any], Dict[str, int], Dict[str, int]]:
        return impl_standardization_stage.run_standardization_stage(self, raw_assets, run_config, output_path, target_domain, LiveBlock=self.dependencies.block_factory)

    # ------------------------------------------------------- web discovery

    def collect_known_hosts(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.collect_known_hosts(*args, **kwargs)

    def merge_additional_assets_into_report(
        self,
        report: Dict[str, Any],
        raw_assets: List[Dict[str, Any]],
        run_config: RunConfig,
        target_domain: Optional[str],
        source_label: str,
    ) -> Dict[str, Any]:
        return impl_standardization_stage.merge_additional_assets_into_report(self, report, raw_assets, run_config, target_domain, source_label)

    def collect_web_discovery_seeds(
        self,
        report: Dict[str, Any],
        target_domain: Optional[str],
        host_filter: Optional[set[str]] = None,
        seed_status_codes: Optional[List[int]] = None,
    ) -> List[Seed]:
        return impl_web_stage.collect_web_discovery_seeds(self, report, target_domain, host_filter, seed_status_codes)

    def run_web_discovery_stage(
        self,
        report: Dict[str, Any],
        target_domain: Optional[str],
        run_config: RunConfig,
        output_path: Any,
    ) -> Optional[WebDiscoveryResult]:
        return impl_web_stage.run_web_discovery_stage(self, report, target_domain, run_config, output_path, LiveBlock=self.dependencies.block_factory, WebDiscoveryService=self.dependencies.web_discovery_factory)

    def _ensure_target_scope(self, target_domain: Optional[str]) -> TargetScope:
        return impl_web_stage._ensure_target_scope(self, target_domain)

    def _web_discovery_policy_for(self, run_config: RunConfig, seeds: List[Seed]) -> WebDiscoveryPolicy:
        return impl_web_stage._web_discovery_policy_for(run_config, seeds)

    def run_web_discovery_supplement_stage(
        self,
        report: Dict[str, Any],
        target_domain: Optional[str],
        run_config: RunConfig,
        output_path: Any,
        seeds: List[Seed],
    ) -> Optional[WebDiscoveryResult]:
        return impl_web_stage.run_web_discovery_supplement_stage(self, report, target_domain, run_config, output_path, seeds, LiveBlock=self.dependencies.block_factory, WebDiscoveryService=self.dependencies.web_discovery_factory)

    def close_web_discovery_session(self) -> None:
        return impl_web_stage.close_web_discovery_session(self)

    def merge_observed_ip_observations(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.merge_observed_ip_observations(*args, **kwargs)

    observed_ip_provenance_label = staticmethod(recon_reporting.observed_ip_provenance_label)

    def write_web_observations(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.write_web_observations(*args, **kwargs)

    def run_web_candidate_standardization_stage(
        self,
        report: Dict[str, Any],
        web_result: Optional[WebDiscoveryResult],
        run_config: RunConfig,
        output_path: Any,
        httpx_path: str,
        target_domain: Optional[str] = None,
        pass_label: str = "web-discovery",
    ) -> Dict[str, Any]:
        return impl_standardization_stage.run_web_candidate_standardization_stage(self, report, web_result, run_config, output_path, httpx_path, target_domain, pass_label, LiveBlock=self.dependencies.block_factory, get_httpx_workers=self.dependencies.httpx_workers)

    def record_asset_provenance(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.record_asset_provenance(*args, **kwargs)

    def flush_asset_provenance(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.flush_asset_provenance(*args, **kwargs)

    def update_asset_provenance_status(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.update_asset_provenance_status(*args, **kwargs)

    def _merge_web_asset_into_groups(
        self,
        report: Dict[str, Any],
        asset: Any,
        groups_by_ip: Dict[str, Dict[str, Any]],
    ) -> None:
        return impl_standardization_stage._merge_web_asset_into_groups(self, report, asset, groups_by_ip)

    def _reverse_dns_in_scope(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization_stage module)."""
        return impl_standardization_stage._reverse_dns_in_scope(self, *args, **kwargs)


    def execute_parallel_stage(
        self,
        items: List[str],
        worker_count: int,
        task_func: Callable[[str], Any],
        on_result: Callable[[str, Any], None],
        output_path: Any,
        report: Dict[str, Any],
        submit_delay: float = 0.0,
        live_block: Optional[LiveBlock] = None,
    ) -> Dict[str, int]:
        return impl_parallel.execute_parallel_stage(self, items, worker_count, task_func, on_result, output_path, report, submit_delay, live_block)

    def submit_stage_item(
        self,
        executor: cf.ThreadPoolExecutor,
        queue: List[str],
        active: Dict[cf.Future, str],
        task_func: Callable[[str], Any],
        submit_delay: float,
        next_submit_at: float,
    ) -> float:
        return impl_parallel.submit_stage_item(executor, queue, active, task_func, submit_delay, next_submit_at)

    def format_standardization_progress(self, done: int, total: int, linked_to_ip: int, unresolved_assets: int) -> str:
        return impl_views.format_standardization_progress(done, total, linked_to_ip, unresolved_assets)

    def format_parallel_stage_progress(self, done: int, total: int, failed: int, active_count: int) -> str:
        return impl_views.format_parallel_stage_progress(done, total, failed, active_count)

    def get_httpx_submit_delay(self) -> float:
        raw = os.environ.get("RECON_ATTACK_SURFACE_DISCOVERY_HTTPX_SUBMIT_DELAY_MS", "500").strip()
        try:
            delay_ms = int(raw)
        except ValueError:
            delay_ms = 500
        if delay_ms < 0:
            delay_ms = 0
        return delay_ms / 1000.0

    def get_wildcard_dns_ips(self, target_domain: Optional[str]) -> List[str]:
        return impl_active_stage.get_wildcard_dns_ips(self, target_domain)

    def annotate_wildcard_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (active_dns module)."""
        return recon_active_dns.annotate_wildcard_asset(*args, **kwargs)

    def init_report(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.init_report(*args, **kwargs)

    def build_dependency_groups(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.build_dependency_groups(*args, **kwargs)

    def empty_ip_group(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.empty_ip_group(*args, **kwargs)

    def build_direct_ip_asset_entry(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.build_direct_ip_asset_entry(*args, **kwargs)

    def build_httpx_asset_entry(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.build_httpx_asset_entry(*args, **kwargs)

    def append_unique_httpx_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.append_unique_httpx_asset(*args, **kwargs)

    def merge_asset_notes(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.merge_asset_notes(*args, **kwargs)

    def extract_asset_host(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.extract_asset_host(*args, **kwargs)

    def extract_url_host(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.extract_url_host(*args, **kwargs)

    def build_unresolved_asset_entry(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.build_unresolved_asset_entry(*args, **kwargs)

    def build_unmapped_asset_entry(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.build_unmapped_asset_entry(*args, **kwargs)

    def persist_report(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.persist_report(*args, **kwargs)

    def atomic_write_json(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.atomic_write_json(*args, **kwargs)

    def build_recon_import_payload(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.build_recon_import_payload(*args, **kwargs)

    def recon_ports_from_group(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.recon_ports_from_group(*args, **kwargs)

    def first_group_ip_notes(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.first_group_ip_notes(*args, **kwargs)

    def recon_asset_notes(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.recon_asset_notes(*args, **kwargs)

    def recon_found_sources(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.recon_found_sources(*args, **kwargs)

    def recon_infrastructure_status(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.recon_infrastructure_status(*args, **kwargs)

    def recon_relation(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.recon_relation(*args, **kwargs)

    def append_host_port_bindings(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.append_host_port_bindings(*args, **kwargs)

    def httpx_status_code(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.httpx_status_code(*args, **kwargs)

    def find_parent_domain_id(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.find_parent_domain_id(*args, **kwargs)

    def normalize_primary_relations(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.normalize_primary_relations(*args, **kwargs)

    def unique_dicts(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.unique_dicts(*args, **kwargs)

    def serialize_ip_group(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.serialize_ip_group(*args, **kwargs)

    def serialize_direct_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.serialize_direct_asset(*args, **kwargs)

    def serialize_httpx_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.serialize_httpx_asset(*args, **kwargs)

    def serialize_unresolved_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.serialize_unresolved_asset(*args, **kwargs)

    def serialize_unmapped_asset(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.serialize_unmapped_asset(*args, **kwargs)

    def append_tool_error_record(self, *args: Any, **kwargs: Any):
        """Delegated to services (reporting module)."""
        return recon_reporting.append_tool_error_record(*args, **kwargs)

    def stderr_tail(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.stderr_tail(*args, **kwargs)

    def run_cdncheck_single(self, host: str, cdncheck_path: str) -> List[Dict[str, Any]]:
        return impl_enrichment_stage.run_cdncheck_single(self, host, cdncheck_path, run_command=self.dependencies.command_runner)

    def run_httpx_single(self, target: str, httpx_path: str) -> Dict[str, Any]:
        return impl_enrichment_stage.run_httpx_single(self, target, httpx_path, run_command=self.dependencies.command_runner)

    def run_nmap_single(self, host: str, nmap_path: str, run_config: RunConfig) -> List[Dict[str, Any]]:
        return impl_enrichment_stage.run_nmap_single(self, host, nmap_path, run_config, run_command=self.dependencies.command_runner)

    def run_nmap_full_scan(self, host: str, nmap_path: str) -> List[Dict[str, Any]]:
        return impl_enrichment_stage.run_nmap_full_scan(self, host, nmap_path, run_command=self.dependencies.command_runner)

    def merge_nmap_discovery_and_services(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.merge_nmap_discovery_and_services(*args, **kwargs)

    def is_ipv6_target(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.is_ipv6_target(*args, **kwargs)

    def concise_httpx_records(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.concise_httpx_records(*args, **kwargs)

    def httpx_redirect_chain(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.httpx_redirect_chain(*args, **kwargs)

    def httpx_has_redirect(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.httpx_has_redirect(*args, **kwargs)

    def httpx_observed_ips(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.httpx_observed_ips(*args, **kwargs)

    def first_httpx_host_ip(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.first_httpx_host_ip(*args, **kwargs)

    def concise_cdncheck_records(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.concise_cdncheck_records(*args, **kwargs)

    def parse_cdncheck_record(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.parse_cdncheck_record(*args, **kwargs)

    def parse_nmap_xml(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.parse_nmap_xml(*args, **kwargs)

    def nmap_scanned_ports(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.nmap_scanned_ports(*args, **kwargs)

    def expand_nmap_port_spec(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.expand_nmap_port_spec(*args, **kwargs)

    def normalize_nmap_port_state(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.normalize_nmap_port_state(*args, **kwargs)

    def pick_service_name(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.pick_service_name(*args, **kwargs)

    def build_service_version(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.build_service_version(*args, **kwargs)

    def concise_nmap_ports(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.concise_nmap_ports(*args, **kwargs)

    def first_text_value(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.first_text_value(*args, **kwargs)

    def parse_jsonl(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.parse_jsonl(*args, **kwargs)

    def build_ip_group_map(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.build_ip_group_map(*args, **kwargs)

    def iter_httpx_assets(self, *args: Any, **kwargs: Any):
        """Delegated to services (graph module)."""
        return recon_graph.iter_httpx_assets(*args, **kwargs)


    def collect_resolved_http_targets(self, report: Dict[str, Any], target_domain: Optional[str] = None) -> List[str]:
        return impl_standardization_stage.collect_resolved_http_targets(self, report, target_domain)

    def host_in_target_scope(self, host: str, target_domain: str) -> bool:
        return impl_standardization_stage.host_in_target_scope(self, host, target_domain)

    def apply_httpx_single_result(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.apply_httpx_single_result(*args, **kwargs)

    httpx_availability_status = staticmethod(recon_standardization.httpx_availability_status)

    def apply_cdncheck_single_result(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.apply_cdncheck_single_result(*args, **kwargs)

    def apply_ports_single_result(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.apply_ports_single_result(*args, **kwargs)

    def initialize_port_scan_notes(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.initialize_port_scan_notes(*args, **kwargs)

    def first_cdn_reason(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.first_cdn_reason(*args, **kwargs)

    def should_skip_ports_for_cdn(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.should_skip_ports_for_cdn(*args, **kwargs)

    def has_cdn_detection(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.has_cdn_detection(*args, **kwargs)

    def empty_cdncheck_record(self, *args: Any, **kwargs: Any):
        """Delegated to services (enrichment module)."""
        return recon_enrichment.empty_cdncheck_record(*args, **kwargs)

    def update_runtime_summary(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.update_runtime_summary(*args, **kwargs)

    def finalize_report_summary(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.finalize_report_summary(*args, **kwargs)

    def record_bool(self, *args: Any, **kwargs: Any):
        """Delegated to services (standardization module)."""
        return recon_standardization.record_bool(*args, **kwargs)


def console_main(argv: Optional[List[str]] = None) -> int:
    """Compatibility entry point: construct a fresh run rather than share a singleton."""
    from recon_attack_surface_discovery.app.wiring import build_orchestrator

    return build_orchestrator().console_main(argv)
