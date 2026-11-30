"""Interactive prompts: printed after a block closes, without frame.

The prompt is painted, printed with a trailing newline and the answer is
read on the next line; input errors are shown next to the prompt without
a block frame.
"""
from __future__ import annotations

import sys
from typing import Any

from recon_attack_surface_discovery.ui.theme import paint


def prompt_line(text: str) -> str:
    """Print a prompt (no frame, no indent) and read the answer on the next line."""
    sys.stdout.write(paint(text, "prompt") + "\n")
    sys.stdout.flush()
    return input("")


def format_prompt(label: str, default: Any = None) -> str:
    if default is None:
        return f"{label} > "
    return f"{label} (default: {default}) > "


def input_error(message: str) -> None:
    """Show an input validation error next to the prompt, without the block."""
    print(paint(message, "error"))
