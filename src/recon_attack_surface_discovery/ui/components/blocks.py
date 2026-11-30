"""Blocks: framed console sections with static and live variants.

Geometry standard (see module docstring of the ui package):
    ┌─[ TITLE ]        block indent = 4 spaces
    │                  blank line opens the content
    │  Name : Value    content indent = 2 spaces after the pipe
    │
    └─                 blank line closes the content
"""
from __future__ import annotations

import sys
from typing import Any, Optional, Sequence

from recon_attack_surface_discovery.ui.console import fit_console_line, visible_len
from recon_attack_surface_discovery.ui.presenter import render_content_lines
from recon_attack_surface_discovery.ui.theme import BLOCK_INDENT, CONTENT_GAP, paint


def _interactive() -> bool:
    """Late binding through the package facade: tests and applications
    patch ``ui.interactive_output`` to simulate a TTY, so components must
    resolve it dynamically instead of binding the name at import time."""
    from recon_attack_surface_discovery import ui as ui_pkg

    return ui_pkg.interactive_output()


def block_header(title: str) -> str:
    return f"{BLOCK_INDENT}┌─[ {paint(str(title), 'title')} ]"


def block_footer() -> str:
    return f"{BLOCK_INDENT}└─"


def content_rows(lines: Sequence[Any]):
    """Full block rows with the global indent and the vertical line."""
    result = []
    for rendered in render_content_lines(lines):
        result.append(f"{BLOCK_INDENT}│{CONTENT_GAP}{rendered}" if rendered else f"{BLOCK_INDENT}│")
    return result


def print_block(title: str, lines: Sequence[Any]) -> None:
    """Emit a static framed block followed by one blank line."""
    print(block_header(title))
    print(f"{BLOCK_INDENT}│")
    for row in content_rows(lines):
        print(row)
    print(f"{BLOCK_INDENT}│")
    print(block_footer())
    print("")


def print_stage_header(index: int, total: int, title: str, lines: Sequence[Any]) -> None:
    print_block(f"PIPELINE {index}/{total} · {title}", lines)


class LiveBlock:
    """Framed block with one in-place rewritten progress row.

    In non-interactive environments transient progress is skipped and the
    block degrades to plain line-by-line output.
    """

    def __init__(self, title: str, lines: Sequence[Any]):
        self.title = title
        self.lines = list(lines)
        self._last_row = ""
        self._progress_active = False
        self._opened = False

    def open(self) -> None:
        if self._opened:
            return
        print(block_header(self.title))
        print(f"{BLOCK_INDENT}│")
        for row in content_rows(self.lines):
            print(row)
        self._opened = True

    def update(self, line: str) -> None:
        if not self._opened:
            self.open()
        if not _interactive():
            return
        row = fit_console_line(f"│{CONTENT_GAP}{line}")
        rendered = f"{BLOCK_INDENT}{paint(row, 'muted')}"
        if rendered != self._last_row:
            sys.stdout.write("\r" + rendered)
            sys.stdout.flush()
            self._last_row = rendered
        self._progress_active = True

    def close(self, final_lines: Optional[Sequence[Any]] = None, keep_last_progress: bool = True) -> None:
        if not self._opened:
            self.open()
        final_lines = list(final_lines or [])
        if self._progress_active and _interactive():
            if keep_last_progress and self._last_row:
                sys.stdout.write("\n")
            else:
                sys.stdout.write("\r" + " " * visible_len(self._last_row) + "\r")
            sys.stdout.flush()
        print(f"{BLOCK_INDENT}│")
        for row in content_rows(final_lines):
            print(row)
        print(f"{BLOCK_INDENT}│")
        print(block_footer())
        print("")
        sys.stdout.flush()
        self._last_row = ""
        self._progress_active = False
        self._opened = False
