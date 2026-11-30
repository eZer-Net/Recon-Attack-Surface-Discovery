"""Progress: in-place spinner and single-row stage progress."""
from __future__ import annotations

import sys
import threading
import time
from typing import Optional

from recon_attack_surface_discovery.ui.console import fit_console_line, visible_len
from recon_attack_surface_discovery.ui.theme import BLOCK_INDENT, CONTENT_GAP, paint


def _interactive() -> bool:
    """Late binding through the package facade (see components.blocks)."""
    from recon_attack_surface_discovery import ui as ui_pkg

    return ui_pkg.interactive_output()

LAST_PROGRESS_LINE = ""


def render_stage_progress(stage_label: str, done: int, total: int) -> None:
    """Single rewritten progress row for linear stages."""
    global LAST_PROGRESS_LINE
    total = max(total, 1)
    width = 24
    filled = min(width, int((done / total) * width)) if total else width
    bar = "#" * filled + "-" * (width - filled)
    raw_line = f"[{bar}] {stage_label:<11} | {done}/{total} all"
    row = fit_console_line(f"│{CONTENT_GAP}{raw_line}")
    rendered = f"{BLOCK_INDENT}{paint(row, 'muted')}"
    if row != LAST_PROGRESS_LINE:
        sys.stdout.write("\r" + rendered)
        sys.stdout.flush()
        LAST_PROGRESS_LINE = row


def clear_progress_cache() -> None:
    global LAST_PROGRESS_LINE
    LAST_PROGRESS_LINE = ""


class Spinner:
    """Indeterminate in-place spinner for long-running helper commands.

    Non-interactive environments get a single plain line without animation.
    """

    FRAMES = ("-", "\\", "|", "/")

    def __init__(self, label: str):
        self.label = label
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._interactive = False
        self._last_row = ""

    def __enter__(self) -> "Spinner":
        self._interactive = _interactive()
        if self._interactive:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        else:
            print(f"{BLOCK_INDENT}{paint('Run', 'muted')} : {self.label}")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._thread:
            self._stop.set()
            self._thread.join()
            self._thread = None
        if self._interactive:
            sys.stdout.write("\r" + " " * visible_len(self._last_row) + "\r")
            sys.stdout.flush()
        self._last_row = ""
        self._stop.clear()

    def _run(self) -> None:
        start = time.time()
        index = 0
        while not self._stop.is_set():
            elapsed = int(time.time() - start)
            frame = self.FRAMES[index % len(self.FRAMES)]
            row = fit_console_line(f"│{CONTENT_GAP}Run : {self.label} {frame} {elapsed:>4}s")
            self._last_row = row
            sys.stdout.write("\r" + f"{BLOCK_INDENT}{paint(row, 'muted')}")
            sys.stdout.flush()
            time.sleep(0.15)
            index += 1
