"""Console theme: geometry constants, palette and color detection.

The visual standard lives here and nowhere else: block geometry values,
the role -> color mapping and the mark glyphs. Components render through
these constants; changing the theme must never require touching logic.
"""
from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, Optional

BLOCK_INDENT = "    "
CONTENT_GAP = "  "
SUB_CONTENT_GAP = "    "

RESET = "\x1b[0m"

# Role -> hex color: titles, prompts/warnings, success, errors, secondary info.
PALETTE: Dict[str, str] = {
    "title": "#22B8CF",
    "prompt": "#E4BC72",
    "success": "#86D993",
    "error": "#ED6464",
    "muted": "#9CA3AF",
}

CHECK_MARK = "✓"
CROSS_MARK = "✗"
BULLET_MARK = "•"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class Section(str):
    """Meaningful sub-header inside a block; rendered with the title color."""


class Param:
    """Name/value parameter line rendered as ``Name : Value``."""

    __slots__ = ("name", "value")

    def __init__(self, name: Any, value: Any):
        self.name = str(name).strip()
        self.value = str(value)


_PALETTE: Optional["_Palette"] = None


class _Palette:
    def __init__(self, stream: Any = None):
        self.enabled = color_enabled(stream)
        self._colors: dict = {}

    def paint(self, text: str, role: Optional[str] = None) -> str:
        if not self.enabled or not text:
            return text
        rgb = self._rgb(role)
        if not rgb:
            return text
        return f"\x1b[38;2;{rgb}m{text}{RESET}"

    def _rgb(self, role: Optional[str]) -> Optional[str]:
        if role not in self._colors:
            hex_value = PALETTE.get(role or "")
            self._colors[role] = (
                ";".join(str(int(hex_value[i:i + 2], 16)) for i in (1, 3, 5)) if hex_value else None
            )
        return self._colors[role]


def _palette() -> _Palette:
    global _PALETTE
    if _PALETTE is None:
        _PALETTE = _Palette()
    return _PALETTE


def reset_palette() -> None:
    """Re-detect color support (used by tests and after env changes)."""
    global _PALETTE
    _PALETTE = None


def color_enabled(stream: Any = None) -> bool:
    """NO_COLOR wins, then FORCE_COLOR, then the TTY check."""
    stream = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR", "").strip():
        return False
    forced = os.environ.get("FORCE_COLOR", "").strip().lower()
    if forced and forced not in {"0", "false", "no"}:
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: str, role: Optional[str] = None) -> str:
    return _palette().paint(text, role)
