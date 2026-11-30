"""Workspace: project paths, output directories and their creation.

The single owner of filesystem layout knowledge. Everything else imports
the path constants from here; nothing hard-codes directory names.
"""
from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RESULTS_DIR = PROJECT_ROOT / "Results"
BIN_DIR = PROJECT_ROOT / "bin"
SECLISTS_DIR = BIN_DIR / "SecLists"
GENERATED_WORDLISTS_DIR = SECLISTS_DIR / ".recon-attack-surface-discovery"
THEHARVESTER_DIR = BIN_DIR / "theHarvester"
TEMP_DOWNLOADS_DIR = PROJECT_ROOT / ".tmp-downloads"


def ensure_directories() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    GENERATED_WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
