"""Parallel component.

Stage logic depends on explicit structural collaborators, not a concrete orchestrator.
"""
from __future__ import annotations

import concurrent.futures as cf
import time
from contextvars import copy_context
from typing import Any, Callable, Dict, List, Optional

from recon_attack_surface_discovery.infrastructure import runtime
from recon_attack_surface_discovery.shared.errors import GracefulStop


from typing import Protocol
from recon_attack_surface_discovery.shared.contracts import ProgressSink

class ParallelOperations(Protocol):
    """Collaborators required by this component; no concrete workflow dependency."""
    format_parallel_stage_progress: Callable[..., Any]
    persist_report: Callable[..., Any]
    submit_stage_item: Callable[..., Any]


def execute_parallel_stage(
    self: ParallelOperations,
    items: List[str],
    worker_count: int,
    task_func: Callable[[str], Any],
    on_result: Callable[[str, Any], None],
    output_path: Any,
    report: Dict[str, Any],
    submit_delay: float = 0.0,
    live_block: Optional[ProgressSink] = None,
) -> Dict[str, int]:
    total = len(items)
    stats = {"total": total, "done": 0, "failed": 0}
    if live_block is not None:
        live_block.update(self.format_parallel_stage_progress(stats['done'], total, stats['failed'], 0))
    if not items:
        return stats

    # Checkpoint throttling: persisting after every single result built
    # and serialized the full diagnostic report O(N) times. One bounded
    # snapshot per interval keeps crash recovery without the I/O storm.
    persist_interval_seconds = 15.0
    last_persist_at = 0.0

    queue = list(items)
    active: Dict[cf.Future, str] = {}
    next_submit_at = 0.0

    executor = cf.ThreadPoolExecutor(max_workers=worker_count)
    try:
        while queue and len(active) < worker_count:
            next_submit_at = self.submit_stage_item(executor, queue, active, task_func, submit_delay, next_submit_at)
            if live_block is not None:
                live_block.update(self.format_parallel_stage_progress(stats['done'], total, stats['failed'], len(active)))

        while active:
            if runtime.STOP_REQUESTED:
                raise GracefulStop()
            done_futures, _ = cf.wait(active.keys(), timeout=0.2, return_when=cf.FIRST_COMPLETED)
            if not done_futures:
                if live_block is not None:
                    live_block.update(self.format_parallel_stage_progress(stats['done'], total, stats['failed'], len(active)))
                continue

            for future in done_futures:
                item = active.pop(future)
                try:
                    result = future.result()
                except GracefulStop:
                    raise
                except Exception:
                    result = None
                    stats['failed'] += 1
                on_result(item, result)
                stats['done'] += 1
            if runtime.STOP_REQUESTED:
                # Results that completed before the stop landed were
                # consumed above (they belong in the partial report);
                # unwind before any new work is submitted.
                raise GracefulStop()
            now = time.monotonic()
            if now - last_persist_at >= persist_interval_seconds:
                self.persist_report(report, output_path, enforce_limits=False)
                last_persist_at = now
            while queue and len(active) < worker_count:
                next_submit_at = self.submit_stage_item(executor, queue, active, task_func, submit_delay, next_submit_at)
            if live_block is not None:
                live_block.update(self.format_parallel_stage_progress(stats['done'], total, stats['failed'], len(active)))
    except GracefulStop:
        # Never join in-flight tool threads on a graceful stop: they can
        # keep running for many minutes (long tool timeouts) and the
        # executor's implicit shutdown(wait=True) would block the whole
        # stop path. Cancel queued work and unwind; the interrupted-run
        # handler in console_session saves the partial report and exits.
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    executor.shutdown(wait=True)

    # Final flush: the last interval's results must land in the
    # checkpoint files too. Checkpoints never enforce dashboard limits —
    # only the final export does.
    self.persist_report(report, output_path, enforce_limits=False)
    return stats


def submit_stage_item(
    executor: cf.ThreadPoolExecutor,
    queue: List[str],
    active: Dict[cf.Future, str],
    task_func: Callable[[str], Any],
    submit_delay: float,
    next_submit_at: float,
) -> float:
    if submit_delay > 0:
        now = time.monotonic()
        if now < next_submit_at:
            time.sleep(next_submit_at - now)
    item = queue.pop(0)
    active[executor.submit(copy_context().run, task_func, item)] = item
    return time.monotonic() + max(submit_delay, 0.0)


