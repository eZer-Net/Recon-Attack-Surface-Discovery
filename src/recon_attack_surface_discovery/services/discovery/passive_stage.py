"""Passive stage component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import queue
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

from recon_attack_surface_discovery.services.input_service import InputService


from typing import Protocol

from recon_attack_surface_discovery.shared.errors import ToolInterruptedError
from recon_attack_surface_discovery.shared.errors import PipelineError

from recon_attack_surface_discovery.infrastructure.configuration import USER_AGENT
from recon_attack_surface_discovery.infrastructure import run_journal

from recon_attack_surface_discovery.infrastructure.runtime import check_tool_interruption

from recon_attack_surface_discovery.shared.contracts import BlockFactory

class PassiveStageOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    _fetch_certificate_transparency: Callable[..., Any]
    build_theharvester_command: Callable[..., Any]
    convert_theharvester_json_to_assets: Callable[..., Any]
    find_theharvester_output_json: Callable[..., Any]
    format_command: Callable[..., Any]
    get_certificate_transparency_timeout: Callable[..., Any]
    get_theharvester_timeout: Callable[..., Any]
    input_service: InputService
    json_path_from_base: Callable[..., Any]
    load_or_create_theharvester_raw_json: Callable[..., Any]
    run_command_with_live_progress: Callable[..., Any]
    summarize_theharvester_console_snapshot_file: Callable[..., Any]


def run_certificate_transparency_stage(self: PassiveStageOperations, target_domain: str, *, LiveBlock: BlockFactory) -> List[Dict[str, Any]]:
    timeout = self.get_certificate_transparency_timeout()
    url = "https://crt.sh/?q=" + urllib.parse.quote(f"%.{target_domain}") + "&output=json"
    # crt.sh is frequently slow or answers 5xx; one failed attempt used
    # to silently drop the whole source. Bounded retries with backoff.
    attempts = 3
    retry_delays = (2.0, 5.0)
    block = LiveBlock(
        "PIPELINE 1/6 · PASSIVE OSINT / Certificate Transparency",
        [
            f"domain  : {target_domain}",
            "source  : crt.sh HTTP API",
            f"timeout : {timeout}s",
            f"retries : {attempts - 1}",
        ],
    )
    block.open()
    started = time.monotonic()
    payload = None
    try:
        for attempt in range(1, attempts + 1):
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            attempt_started = time.monotonic()
            # Daemon worker with a bounded wait: a hung/dribbling query
            # must neither block the stage beyond the timeout nor keep
            # the interpreter alive at exit. A ThreadPoolExecutor worker
            # is non-daemon (joined at process exit), so an abandoned
            # urlopen used to hang the CLI for minutes after this stage
            # had already reported "skipped".
            box: "queue.SimpleQueue[Any]" = queue.SimpleQueue()

            def _run_crtsh_query(req: urllib.request.Request = request, result_box: "queue.SimpleQueue[Any]" = box) -> None:
                try:
                    result_box.put(self._fetch_certificate_transparency(req, timeout))
                except Exception as exc:  # forwarded to the main thread
                    result_box.put(exc)

            worker = threading.Thread(target=_run_crtsh_query, name=f"crtsh-attempt-{attempt}", daemon=True)
            worker.start()
            try:
                sentinel = object()
                attempt_payload: Any = sentinel
                deadline = attempt_started + timeout
                while attempt_payload is sentinel:
                    try:
                        attempt_payload = box.get(timeout=0.25)
                    except queue.Empty:
                        pass
                    if attempt_payload is sentinel:
                        elapsed = int(time.monotonic() - attempt_started)
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"crt.sh did not answer within {timeout}s")
                        block.update(f"[{'#' * min(20, elapsed % 21):<20}] crt.sh query | attempt {attempt}/{attempts} | elapsed {elapsed}s")
                if isinstance(attempt_payload, BaseException):
                    raise attempt_payload
                payload = attempt_payload
                break
            except Exception as exc:
                run_journal.event(
                    "tool-error", stage="passive-discovery", source="certificate-transparency",
                    attempt=attempt, error=type(exc).__name__, http_status=getattr(exc, "code", None),
                )
                if attempt >= attempts:
                    raise
                delay = retry_delays[min(attempt - 1, len(retry_delays) - 1)]
                block.update(f"crt.sh attempt {attempt}/{attempts} failed ({type(exc).__name__}); retrying in {int(delay)}s")
                time.sleep(delay)
    except Exception as exc:
        block.close(["status  : skipped", f"reason  : {exc}", "continue: theHarvester and remaining stages"], keep_last_progress=False)
        return []

    assets: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict):
            continue
        for raw_name in str(item.get("name_value", "")).splitlines():
            host = self.input_service.normalize_domain_input(raw_name)
            if not host or (host != target_domain and not host.endswith("." + target_domain)) or host in seen:
                continue
            seen.add(host)
            assets.append({"value": host, "type": "domain" if host == target_domain else "subdomain", "notes": "Certificate Transparency"})
    block.close(["status  : completed", f"assets  : {len(assets)}", f"elapsed : {int(time.monotonic() - started)}s"])
    run_journal.event("source-completed", stage="passive-discovery", source="certificate-transparency", count=len(assets))
    return assets


def run_theharvester_stage(
    self: PassiveStageOperations,
    target_domain: str,
    theharvester_path: str,
    raw_output_base_path: Path,
    *, LiveBlock: BlockFactory
) -> Tuple[Dict[str, Any], Path, List[Dict[str, Any]], int]:
    raw_json_path = self.json_path_from_base(raw_output_base_path)
    timeout = self.get_theharvester_timeout()

    # theHarvester always writes its own <name>.json and <name>.xml files
    # next to the -f prefix. Keep that tool output outside Results/ so the
    # public Results/ directory contains only the two stable project artifacts:
    #   1. <target>-theharvester.json
    #   2. <target>_<timestamp>.json
    with tempfile.TemporaryDirectory(prefix="recon-attack-surface-discovery-theharvester-") as temp_dir:
        tool_output_base_path = Path(temp_dir) / raw_output_base_path.name
        command, cwd = self.build_theharvester_command(theharvester_path, target_domain, tool_output_base_path)
        started_at = time.time()

        stage_block = LiveBlock(
            "PIPELINE 1/6 · PASSIVE OSINT / theHarvester",
            [
                f"domain      : {target_domain}",
                f"raw-json    : {raw_json_path}",
                f"command    : {self.format_command(command)}",
            ],
        )
        stage_block.open()

        try:
            completed = self.run_command_with_live_progress(
                command=command,
                cwd=cwd,
                timeout=timeout,
                live_block=stage_block,
                label="theHarvester OSINT",
            )
            check_tool_interruption(completed.returncode, command[0])
        except (ToolInterruptedError, PermissionError) as exc:
            stage_block.close(["status : interrupted", f"reason : {exc}"], keep_last_progress=False)
            raise ToolInterruptedError(
                f"theHarvester did not complete: {exc}. Review OS security logs before retrying."
            ) from exc
        except PipelineError as exc:
            # A timed-out theHarvester must not kill the whole run: the
            # remaining stages continue with the other sources (same
            # degradation contract as the crt.sh stage above). Exit code
            # 124 is the conventional timeout status.
            stage_block.close([
                "status : skipped",
                f"reason : {exc}",
                "continue: certificate transparency and remaining stages",
            ], keep_last_progress=False)
            run_journal.event("tool-error", stage="passive-discovery", source="theHarvester", error=type(exc).__name__)
            return {"status": "theharvester-timed-out", "path": str(raw_json_path)}, raw_json_path, [], 124

        discovered_json_path = self.find_theharvester_output_json(
            canonical_raw_json_path=self.json_path_from_base(tool_output_base_path),
            raw_output_base_path=tool_output_base_path,
            target_domain=target_domain,
            started_at=started_at,
        )
        raw_harvester_json = self.load_or_create_theharvester_raw_json(
            canonical_raw_json_path=raw_json_path,
            discovered_json_path=discovered_json_path,
            completed=completed,
            target_domain=target_domain,
            command=command,
            cwd=cwd,
        )

    converted_assets = self.convert_theharvester_json_to_assets(target_domain, raw_harvester_json)
    raw_counts = self.summarize_theharvester_console_snapshot_file(raw_json_path)

    stage_block.close(
        [
            f"raw-json    : {raw_json_path}",
            f"ASNS found  : {raw_counts.get('ASNS found', 0)}",
            f"Urls found  : {raw_counts.get('Interesting Urls found', 0)}",
            f"LinkedIn    : {raw_counts.get('LinkedIn users found', 0)}",
            f"IPs found   : {raw_counts.get('IPs found', 0)}",
            f"Emails found: {raw_counts.get('Emails found', 0)}",
            f"Hosts found : {raw_counts.get('Hosts found', 0)}",
        ]
    )
    run_journal.event("source-completed", stage="passive-discovery", source="theHarvester", count=len(converted_assets), exit_code=completed.returncode)
    return raw_harvester_json, raw_json_path, converted_assets, completed.returncode


