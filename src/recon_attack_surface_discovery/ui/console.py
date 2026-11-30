"""Console line handling: visible width, safe trimming, in-place redraw.

ANSI-aware line fitting so in-place progress rows never cut through
escape sequences and always fill the full terminal width.
"""
from __future__ import annotations

import shutil
import sys
from typing import Any, List, Optional

from recon_attack_surface_discovery.ui.theme import ANSI_RE, RESET


def interactive_output(stream: Any = None) -> bool:
    """True when in-place redraw is safe (TTY stdout)."""
    stream = stream if stream is not None else sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def visible_len(text: str) -> int:
    return len(ANSI_RE.sub("", text))


def fit_visible(text: str, columns: Optional[int] = None) -> str:
    """Trim a line to the terminal width without cutting through ANSI codes."""
    columns = shutil.get_terminal_size((100, 20)).columns if columns is None else columns
    max_len = max(40, columns - 1)
    if visible_len(text) <= max_len:
        return text
    limit = max_len - 3
    out: List[str] = []
    used = 0
    index = 0
    while index < len(text):
        match = ANSI_RE.match(text, index)
        if match:
            out.append(match.group(0))
            index = match.end()
            continue
        if used >= limit:
            break
        out.append(text[index])
        used += 1
        index += 1
    body = "".join(out)
    if ANSI_RE.search(body) and not body.endswith(RESET):
        body += RESET
    return body + "..."


def fit_console_line(value: str, columns: Optional[int] = None) -> str:
    """Trim and pad to full terminal width; used for in-place redraw rows."""
    columns = shutil.get_terminal_size((100, 20)).columns if columns is None else columns
    max_len = max(40, columns - 1)
    value = fit_visible(value, columns)
    pad = max_len - visible_len(value)
    return value + " " * max(pad, 0)
