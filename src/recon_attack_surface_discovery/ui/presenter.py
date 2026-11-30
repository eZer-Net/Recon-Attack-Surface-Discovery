"""Presenter: prepared data -> rendered block content rows.

The presenter knows how parameter groups align, how values are styled by
their meaning and how marks are colored. It never prints and never makes
decisions — components hand it lines and receive styled rows back.
"""
from __future__ import annotations

import re
from typing import Any, List, Optional, Sequence, Tuple

from recon_attack_surface_discovery.ui.theme import (
    BULLET_MARK,
    CHECK_MARK,
    CROSS_MARK,
    Param,
    Section,
    paint,
)

# name : value — the name is a short technical label, the colon is followed
# by whitespace. Lines such as "https://host" do not match (no space after
# the colon) and stay plain text.
PARAM_RE = re.compile(r"^\s*([A-Za-z0-9_][A-Za-z0-9_./ ()-]{0,39}?)\s*:\s+(\S.*?)\s*$")

_SUCCESS_VALUES = ("completed", "ready", "accepted", "passed", "valid")
_WARNING_VALUES = ("skipped", "interrupted", "not-scanned", "completed with warning")
_ERROR_VALUES = ("failed", "aborted")


def _value_role(value: str) -> Optional[str]:
    low = value.strip().lower()
    if not low:
        return None
    if low.startswith(_ERROR_VALUES) or "error" in low.split(",")[0]:
        return "error"
    if low.startswith(_WARNING_VALUES) or "warning" in low:
        return "prompt"
    if low.startswith(_SUCCESS_VALUES):
        return "success"
    return None


def _render_marked(line: str) -> str:
    mark, rest = line[0], line[1:]
    if mark == CHECK_MARK:
        return paint(mark, "success") + rest
    if mark == CROSS_MARK:
        return paint(mark, "error") + rest
    if mark == BULLET_MARK:
        return paint(mark, "muted") + rest
    return line


def _flush_params(group: List[Tuple[str, str]], rows: List[str]) -> None:
    if not group:
        return
    width = max(len(name) for name, _ in group)
    for name, value in group:
        role = _value_role(value)
        rendered = paint(f"{name.ljust(width)} : ", "muted")
        rows.append(f"{rendered}{paint(value, role) if role else value}")
    group.clear()


def render_content_lines(lines: Sequence[Any]) -> List[str]:
    """Render block content: aligned Name : Value groups and styled lines."""
    rows: List[str] = []
    group: List[Tuple[str, str]] = []
    for line in lines:
        if isinstance(line, Param):
            group.append((line.name, line.value))
            continue
        text = str(line)
        if not text.strip():
            _flush_params(group, rows)
            rows.append("")
            continue
        if isinstance(line, Section):
            _flush_params(group, rows)
            rows.append(paint(text.rstrip(), "title"))
            continue
        match = PARAM_RE.match(text) if not text.startswith(" ") else None
        if match:
            group.append((match.group(1).strip(), match.group(2)))
            continue
        _flush_params(group, rows)
        rows.append(_render_marked(text))
    _flush_params(group, rows)
    return rows
