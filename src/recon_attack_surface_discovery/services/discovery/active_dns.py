"""Active DNS discovery data helpers.

Wordlist accounting and wildcard annotation shared by the Gobuster
stage. Process spawning and pacing stay in the orchestration layer.
"""

from __future__ import annotations

from pathlib import Path
from dataclasses import replace
from typing import Any


def count_wordlist_entries(wordlist: Path) -> int:
    try:
        with wordlist.open("r", encoding="utf-8", errors="ignore") as handle:
            return sum(1 for line in handle if line.strip() and not line.lstrip().startswith("#"))
    except OSError:
        return 0


def annotate_wildcard_asset(asset: Any) -> Any:
    note = "wildcard-dns"
    existing = str(asset.notes or "").strip()
    parts = [part.strip() for part in existing.split(";") if part.strip()]
    if note not in parts:
        parts.append(note)
    return replace(asset, notes="; ".join(parts))
