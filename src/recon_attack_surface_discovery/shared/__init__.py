"""Pure shared foundation with lazy legacy imports.

Core users import their models/errors directly. Historical UI and runtime
exports are resolved only on explicit legacy access; no eager layer crossing.
"""
from importlib import import_module

from recon_attack_surface_discovery.shared.errors import GracefulStop, InputValidationError, InstallError, PipelineError, ToolInterruptedError
from recon_attack_surface_discovery.shared.models import DEFAULT_PORTS, NormalizedAsset, RunConfig
from recon_attack_surface_discovery.shared.normalization import DOMAIN_RE, IP_RANGE_RE, extract_asset_host, extract_url_host, normalize_ip_candidate, record_bool

_LEGACY_EXPORTS = {'BULLET_MARK': 'recon_attack_surface_discovery.ui',
 'CHECK_MARK': 'recon_attack_surface_discovery.ui',
 'CROSS_MARK': 'recon_attack_surface_discovery.ui',
 'LAST_PROGRESS_LINE': 'recon_attack_surface_discovery.ui',
 'LiveBlock': 'recon_attack_surface_discovery.ui',
 'Spinner': 'recon_attack_surface_discovery.ui',
 'clear_progress_cache': 'recon_attack_surface_discovery.ui',
 'fit_console_line': 'recon_attack_surface_discovery.ui',
 'print_block': 'recon_attack_surface_discovery.ui',
 'print_stage_header': 'recon_attack_surface_discovery.ui',
 'render_stage_progress': 'recon_attack_surface_discovery.ui',
 'BIN_DIR': 'recon_attack_surface_discovery.infrastructure.workspace',
 'GENERATED_WORDLISTS_DIR': 'recon_attack_surface_discovery.infrastructure.workspace',
 'PROJECT_ROOT': 'recon_attack_surface_discovery.infrastructure.workspace',
 'RESULTS_DIR': 'recon_attack_surface_discovery.infrastructure.workspace',
 'SECLISTS_DIR': 'recon_attack_surface_discovery.infrastructure.workspace',
 'THEHARVESTER_DIR': 'recon_attack_surface_discovery.infrastructure.workspace',
 'ensure_directories': 'recon_attack_surface_discovery.infrastructure.workspace',
 'APT_FALLBACK_PACKAGES': 'recon_attack_surface_discovery.infrastructure.configuration',
 'HTTPX_SERVICE_HINTS': 'recon_attack_surface_discovery.infrastructure.configuration',
 'HTTPX_TRIGGER_PORTS': 'recon_attack_surface_discovery.infrastructure.configuration',
 'HTTPX_TRIGGER_STATES': 'recon_attack_surface_discovery.infrastructure.configuration',
 'THEHARVESTER_REPO_URL': 'recon_attack_surface_discovery.infrastructure.configuration',
 'TOOL_SPECS': 'recon_attack_surface_discovery.infrastructure.configuration',
 'USER_AGENT': 'recon_attack_surface_discovery.infrastructure.configuration',
 'VISIBLE_PORT_STATES': 'recon_attack_surface_discovery.infrastructure.configuration',
 'get_cdncheck_workers': 'recon_attack_surface_discovery.infrastructure.configuration',
 'get_httpx_workers': 'recon_attack_surface_discovery.infrastructure.configuration',
 'get_ports_workers': 'recon_attack_surface_discovery.infrastructure.configuration',
 'get_worker_value': 'recon_attack_surface_discovery.infrastructure.configuration',
 'check_tool_interruption': 'recon_attack_surface_discovery.infrastructure.runtime',
 'format_failed_command': 'recon_attack_surface_discovery.infrastructure.runtime',
 'install_signal_handlers': 'recon_attack_surface_discovery.infrastructure.runtime',
 'is_debian_like': 'recon_attack_surface_discovery.infrastructure.runtime',
 'is_macos': 'recon_attack_surface_discovery.infrastructure.runtime',
 'run_command': 'recon_attack_surface_discovery.compatibility',
 'download_latest_release_binary': 'recon_attack_surface_discovery.infrastructure.install',
 'extract_binary_from_archive': 'recon_attack_surface_discovery.infrastructure.install',
 'find_archive_member': 'recon_attack_surface_discovery.infrastructure.install'}

__all__ = ['APT_FALLBACK_PACKAGES',
 'BIN_DIR',
 'BULLET_MARK',
 'CHECK_MARK',
 'CROSS_MARK',
 'DEFAULT_PORTS',
 'DOMAIN_RE',
 'GENERATED_WORDLISTS_DIR',
 'GracefulStop',
 'HTTPX_SERVICE_HINTS',
 'HTTPX_TRIGGER_PORTS',
 'HTTPX_TRIGGER_STATES',
 'IP_RANGE_RE',
 'InputValidationError',
 'InstallError',
 'LAST_PROGRESS_LINE',
 'LiveBlock',
 'NormalizedAsset',
 'PROJECT_ROOT',
 'PipelineError',
 'RESULTS_DIR',
 'RunConfig',
 'SECLISTS_DIR',
 'Spinner',
 'THEHARVESTER_DIR',
 'THEHARVESTER_REPO_URL',
 'TOOL_SPECS',
 'ToolInterruptedError',
 'USER_AGENT',
 'VISIBLE_PORT_STATES',
 'check_tool_interruption',
 'clear_progress_cache',
 'download_latest_release_binary',
 'ensure_directories',
 'extract_binary_from_archive',
 'find_archive_member',
 'fit_console_line',
 'format_failed_command',
 'get_cdncheck_workers',
 'get_httpx_workers',
 'get_ports_workers',
 'get_worker_value',
 'install_signal_handlers',
 'is_debian_like',
 'is_macos',
 'print_block',
 'print_stage_header',
 'render_stage_progress',
 'run_command']

def __getattr__(name: str):
    module = _LEGACY_EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(module), name)

def __dir__():
    return sorted(set(globals()) | set(__all__))
