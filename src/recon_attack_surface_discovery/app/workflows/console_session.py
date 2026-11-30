"""Console session component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import os
import sys
import json
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional

from recon_attack_surface_discovery import ui
from recon_attack_surface_discovery.infrastructure.configuration import (
    get_cdncheck_workers, get_dns_workers, get_httpx_workers, get_ports_workers,
)
from recon_attack_surface_discovery.infrastructure.events import EventBus
from recon_attack_surface_discovery.infrastructure import run_journal
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.tool_service import ToolService
from recon_attack_surface_discovery.services.reporting import atomic_write_json
from recon_attack_surface_discovery.services.url_report import build_http_summary, build_url_report
from recon_attack_surface_discovery.shared.errors import GracefulStop
from recon_attack_surface_discovery.shared.errors import InputValidationError


from typing import Protocol

from recon_attack_surface_discovery.shared.errors import ToolInterruptedError

from recon_attack_surface_discovery.shared.contracts import BlockWriter

class ConsoleSessionOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _console_main: Callable[..., Any]
    _emit: Callable[..., Any]
    cli_config_requested: Callable[..., Any]
    events: EventBus
    finalize_report_summary: Callable[..., Any]
    input_service: InputService
    json_path_from_base: Callable[..., Any]
    parse_cli_args: Callable[..., Any]
    persist_report: Callable[..., Any]
    print_configuration_summary: Callable[..., Any]
    print_pipeline_architecture: Callable[..., Any]
    run_config_from_cli: Callable[..., Any]
    run_pipeline: Callable[..., Any]
    tool_service: ToolService


def _hard_exit(code: int) -> None:
    """Terminate without joining surviving worker threads.

    A graceful stop intentionally leaves in-flight tool runner threads
    (executor ``shutdown(wait=False)``); since Python 3.9 those threads
    are non-daemon and would be joined at interpreter exit, hanging the
    process until the tools' long timeouts expire. The report and the
    journal are already persisted at this point, so exit immediately."""
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


def console_main(self: ConsoleSessionOperations, argv: Optional[List[str]] = None, *, print_block: BlockWriter) -> int:
    try:
        return self._console_main(argv)
    except ToolInterruptedError as exc:
        print_block("TOOL INTERRUPTED", [str(exc), "status : aborted; no new dashboard report"])
        return 1
    except GracefulStop:
        # Ctrl+C / SIGTERM during the interactive configuration prompts or
        # tool installation — i.e. before the pipeline's own GracefulStop
        # handler runs. Without this branch the signal escapes as a raw
        # traceback.
        print_block("STOP", [
            "status : interrupted before the pipeline started; no report",
        ])
        return 130
    except InputValidationError as exc:
        print_block("CONFIGURATION ERROR", [str(exc), "status : aborted; no new dashboard report"])
        return 1
    except EOFError:
        # Interactive prompts read from stdin; a closed/empty stdin (cron,
        # CI, redirected input) must abort cleanly, not with a traceback.
        print_block("INPUT ERROR", [
            "status : standard input closed before configuration completed; no report",
        ])
        return 1
    except OSError as exc:
        # Startup filesystem failures (read-only volume, stripped
        # permissions, disk full) surface as a clean message, not a
        # traceback.
        print_block("STARTUP ERROR", [
            f"reason : {type(exc).__name__}: {exc}",
            "status : aborted; no new dashboard report",
        ])
        return 1


def _console_main(self: ConsoleSessionOperations, argv: Optional[List[str]] = None, *, ensure_directories: Any, install_signal_handlers: Any, print_block: BlockWriter, view: Any = None) -> int:
    install_signal_handlers()
    ensure_directories()
    argv = sys.argv[1:] if argv is None else argv
    args = self.parse_cli_args(argv)

    target_domain = self.input_service.resolve_domain_input(args.target)
    print_block("TARGET", [f"domain : {target_domain}"])

    run_config = self.run_config_from_cli(args) if self.cli_config_requested(args) else self.input_service.configure_pipeline()
    # Fail fast on invalid worker-pool configuration (environment): the
    # values are consumed lazily deep inside the pipeline, and a raise
    # there would abort the run with a traceback mid-stage.
    get_httpx_workers()
    get_cdncheck_workers()
    get_ports_workers()
    get_dns_workers()
    self.print_pipeline_architecture(run_config)
    self.tool_service.print_tools_catalog(run_config)
    tool_paths = self.tool_service.ensure_required_tools_installed(run_config)
    dns_wordlist = self.tool_service.ensure_dns_wordlist(run_config)
    if dns_wordlist is not None:
        run_config = replace(run_config, dns_wordlist_path=str(dns_wordlist))
    theharvester_api_sources = self.tool_service.configure_theharvester_api_keys_from_env(tool_paths["theharvester"])
    self.print_configuration_summary(target_domain, run_config)

    output_path = self.input_service.build_output_path_for_domain(target_domain)
    raw_harvester_base_path = self.input_service.build_theharvester_raw_base_path(target_domain)

    print_block(
        "PIPELINE",
        [
            f"result-path        : {output_path}",
            f"raw-harvester-json : {self.json_path_from_base(raw_harvester_base_path)}",
            f"input-domain       : {target_domain}",
            f"ports              : {run_config.ports_display}",
            f"port state filter  : {run_config.port_states}",
            "",
            ui.Section("Stages"),
            "1. passive and active asset discovery",
            "2. merge, DNS resolution and HTTP filtering",
            "3. initial IP -> domain -> subdomain graph",
            "4. CDN detection and unique-IP port scanning",
            "5. Recon JSON export",
        ],
    )

    with run_journal.activate(output_path) as journal:
        report: Optional[Dict[str, Any]] = None
        try:
            report = self.run_pipeline(
                target_domain,
                tool_paths,
                run_config,
                output_path,
                raw_harvester_base_path,
                theharvester_api_sources,
            )
        except GracefulStop:
            journal.event("run-interrupted")
            if view is not None:
                view.abort()
            if report is None:
                # The assignment above never completed: the interrupt hit
                # mid-pipeline. The orchestrator keeps the live report
                # reference, so a partial result is still savable.
                report = getattr(self, "_report", None)
            if report is not None:
                self.finalize_report_summary(report)
                report["events"] = self.events.snapshot()
                try:
                    self.persist_report(report, output_path)
                except Exception as exc:
                    print_block("STOP", [
                        "status       : interrupted; partial report could not be saved",
                        f"reason       : {type(exc).__name__}: {exc}",
                    ])
                    _hard_exit(130)
                self._emit("report-saved", path=str(output_path), interrupted=True)
                print_block("STOP", [f"recon-import : {output_path}", f"pipeline-log : {output_path.with_name(output_path.stem + '_pipeline' + output_path.suffix)}", "status       : interrupted"])
            else:
                print_block("STOP", ["status       : interrupted before report initialization"])
            _hard_exit(130)
        except Exception as exc:
            journal.event("run-failed", error=type(exc).__name__)
            if view is not None:
                view.abort()
            report = getattr(self, "_report", None)
            lines = [f"reason       : {type(exc).__name__}: {exc}", "status       : failed; no completed import"]
            if report is not None:
                report.setdefault("summary", {})["run-status"] = "failed"
                try:
                    self.finalize_report_summary(report)
                    report["events"] = self.events.snapshot()
                    self.persist_report(report, output_path, enforce_limits=False)
                    lines.append(f"checkpoint   : {output_path}")
                except Exception as save_error:
                    lines.append(f"checkpoint error: {type(save_error).__name__}: {save_error}")
            print_block("PIPELINE ERROR", lines)
            return 1

        journal.event("stage-started", "report-generation")
        if view is not None:
            view.begin(6, "REPORT GENERATION")
        self.finalize_report_summary(report)
        report["events"] = self.events.snapshot()
        url_path = output_path.with_name(output_path.stem + "_urls.json")
        try:
            # Save the independent URL report even if the dashboard export
            # later exceeds the dashboard's documented import limits.
            url_report = build_url_report(report, run_config.status_codes, journal.root / "logs/http-exchanges.jsonl")
            atomic_write_json(url_path, url_report)
            self.persist_report(report, output_path, url_report=url_report, canonical=True)
        except Exception as exc:
            journal.event("run-failed", "report-generation", error=type(exc).__name__)
            print_block("REPORT ERROR", [
                f"reason       : {type(exc).__name__}: {exc}",
                "status       : final export not confirmed importable; inspect the diagnostic and result files",
            ])
            return 1
        self._emit("report-saved", path=str(output_path), interrupted=False)
        http_summary = build_http_summary(journal.root / "logs/http-exchanges.jsonl")
        journal.append("artifacts/web/http-status-summary.jsonl", http_summary)
        journal.artifact("06-export", {"summary": report.get("summary", {}), "output": output_path.name})
        journal.event("stage-completed", "report-generation")
        if journal.failures:
            print_block("DIAGNOSTICS", [f"Journal write errors : {journal.failures}"])
        if view is not None:
            # Count the actual written dashboard JSON, not intermediate groups.
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            view.finish_report(payload, report, output_path, details_path=journal.root,
                               url_report=url_report, url_path=url_path, status_filter=run_config.status_filter_display)
        else:
            print_block("DONE", [f"recon-import : {output_path}", f"pipeline-log : {output_path.with_name(output_path.stem + '_pipeline' + output_path.suffix)}", "status       : completed"])
        return 0


