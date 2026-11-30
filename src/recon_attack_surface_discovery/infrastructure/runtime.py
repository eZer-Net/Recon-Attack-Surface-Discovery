"""Runtime: process execution, graceful stop state and platform checks.

The single place that spawns external processes: timeouts, exit codes,
stdout/stderr capture and the interruption heuristics. Every tool runner
goes through ``run_command`` — never through a private subprocess call.
"""
from __future__ import annotations

import os
import platform
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, ContextManager, Dict, List, Optional

from recon_attack_surface_discovery.infrastructure import run_journal
from recon_attack_surface_discovery.shared.errors import GracefulStop, PipelineError, ToolInterruptedError

STOP_REQUESTED = False

# POSIX tools run in their own process group so a kill reaches every
# spawned child; Windows has no process groups via start_new_session.
POSIX_PROCESS_GROUPS = platform.system().lower() != "windows"


def check_tool_interruption(returncode: int, executable: str) -> None:
    # POSIX subprocess returns a negative signal number. Shell wrappers may
    # instead return 128 + signal. Neither proves a malware detection.
    if returncode < 0 or returncode in (137, 143):
        raise ToolInterruptedError(
            f"Tool terminated unexpectedly (exit {returncode}): {executable}. "
            "No automatic retry. Check OS security/diagnostic logs before running again."
        )


def install_signal_handlers() -> None:
    def _handler(signum: int, frame: Any) -> None:
        del signum, frame
        global STOP_REQUESTED
        if STOP_REQUESTED:
            # A stop is already in progress: the first signal raised
            # GracefulStop somewhere in the pipeline. Re-raising here
            # would interrupt the partial-report save itself (e.g.
            # between write and rename in atomic_write_json). The press
            # is recorded; it does not re-interrupt.
            return
        STOP_REQUESTED = True
        raise GracefulStop()

    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)


def request_stop() -> None:
    """Cooperative stop flag consumed by long-running loops."""
    global STOP_REQUESTED
    STOP_REQUESTED = True


def reset_stop_state() -> None:
    global STOP_REQUESTED
    STOP_REQUESTED = False


def is_macos() -> bool:
    return platform.system().lower() == "darwin"


def is_debian_like() -> bool:
    os_release = Path("/etc/os-release")
    if not os_release.is_file():
        return False
    text = os_release.read_text(encoding="utf-8", errors="ignore").lower()
    return "debian" in text or "ubuntu" in text


def run_command(
    args: List[str],
    label: str,
    timeout: Optional[int] = None,
    check: bool = False,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    show_spinner: bool = False,
    *,
    progress_factory: Optional[Callable[[str], ContextManager[Any]]] = None,
) -> subprocess.CompletedProcess[str]:
    if STOP_REQUESTED:
        raise GracefulStop()
    started = time.monotonic()
    run_journal.command(args, label, None, outcome="started")
    # Tool output is not guaranteed UTF-8 (banners, Windows tools, binary
    # probes); undecodable bytes must degrade, not crash the stage with
    # UnicodeDecodeError inside communicate().
    process = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        env=env,
        cwd=str(cwd) if cwd else None,
        start_new_session=POSIX_PROCESS_GROUPS,
    )
    try:
        if show_spinner and progress_factory is not None:
            with progress_factory(label):
                stdout, stderr = process.communicate(timeout=timeout)
        else:
            stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(args, label, process.returncode, stdout, stderr, "timeout", started)
        raise PipelineError(f"Command timed out: {' '.join(args)}")
    except KeyboardInterrupt:
        _kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(args, label, process.returncode, stdout, stderr, "interrupted", started)
        raise GracefulStop()
    except GracefulStop:
        # The graceful-stop signal handler raises from inside communicate();
        # without this branch the tool keeps running orphaned in its own
        # process group after the pipeline unwinds.
        _kill_process_tree(process)
        stdout, stderr = process.communicate()
        run_journal.command(args, label, process.returncode, stdout, stderr, "interrupted", started)
        raise

    completed = subprocess.CompletedProcess(args=args, returncode=process.returncode, stdout=stdout, stderr=stderr)
    run_journal.command(args, label, completed.returncode, stdout, stderr, started=started)
    if check and completed.returncode != 0:
        raise PipelineError(format_failed_command(completed))
    return completed


def _kill_process_tree(process: subprocess.Popen) -> None:
    """Kill the tool and every process it spawned.

    ``start_new_session`` puts each tool in its own POSIX process group;
    killing the group takes down child helpers (shell wrappers, go tool
    subprocesses) that a bare ``process.kill()`` would orphan."""
    if POSIX_PROCESS_GROUPS:
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    process.kill()


def format_failed_command(completed: subprocess.CompletedProcess[str]) -> str:
    stderr_excerpt = (completed.stderr or "").strip().splitlines()[-5:]
    stdout_excerpt = (completed.stdout or "").strip().splitlines()[-5:]
    excerpt = "\n".join([line for line in stderr_excerpt or stdout_excerpt if line])
    return f"Command failed with exit code {completed.returncode}: {' '.join(completed.args)}\n{excerpt}"
