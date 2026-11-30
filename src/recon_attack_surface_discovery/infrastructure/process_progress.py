"""Process progress component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any, Callable, List, Optional

from recon_attack_surface_discovery.infrastructure import runtime, run_journal
from recon_attack_surface_discovery.shared.errors import GracefulStop


from typing import Protocol
from recon_attack_surface_discovery.shared.contracts import ProgressSink

from recon_attack_surface_discovery.shared.errors import PipelineError

from recon_attack_surface_discovery.infrastructure.runtime import check_tool_interruption

class ProcessProgressOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    format_command: Callable[..., Any]
    format_indeterminate_progress: Callable[..., Any]


def run_command_with_live_progress(
    self: ProcessProgressOperations,
    command: List[str],
    cwd: Optional[Path],
    timeout: int,
    live_block: ProgressSink,
    label: str,
) -> subprocess.CompletedProcess[str]:
    if runtime.STOP_REQUESTED:
        raise GracefulStop()

    started = time.monotonic()
    run_journal.command(command, label, None, outcome="started")
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(cwd) if cwd else None,
        start_new_session=runtime.POSIX_PROCESS_GROUPS,
    )
    stdout = ""
    stderr = ""
    interrupted_reason: Optional[str] = None
    try:
        while True:
            elapsed = time.monotonic() - started
            if timeout and elapsed > timeout:
                interrupted_reason = "timeout"
                break
            try:
                stdout, stderr = process.communicate(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                live_block.update(self.format_indeterminate_progress(label, elapsed))
                if runtime.STOP_REQUESTED:
                    interrupted_reason = "interrupted"
                    break
    except KeyboardInterrupt:
        runtime._kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(command, label, process.returncode, stdout, stderr, "interrupted", started)
        raise GracefulStop()
    except GracefulStop:
        # The graceful-stop signal handler raises from inside communicate();
        # the tool must be killed and journaled before the stop unwinds.
        runtime._kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(command, label, process.returncode, stdout, stderr, "interrupted", started)
        raise

    if interrupted_reason == "timeout":
        runtime._kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(command, label, process.returncode, stdout, stderr, "timeout", started)
        raise PipelineError(f"Command timed out: {self.format_command(command)}")
    if interrupted_reason == "interrupted":
        runtime._kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(command, label, process.returncode, stdout, stderr, "interrupted", started)
        raise GracefulStop()

    run_journal.command(command, label, process.returncode, stdout, stderr, started=started)
    if label == "theHarvester OSINT":
        check_tool_interruption(process.returncode, command[0])
    live_block.update(self.format_indeterminate_progress(label, time.monotonic() - started, done=True))
    return subprocess.CompletedProcess(args=command, returncode=process.returncode, stdout=stdout, stderr=stderr)


