"""Read-only macOS quarantine preflight for tool runtimes.

A copied virtual environment can have the correct interpreter path but still
contain quarantined native extensions. Never execute it to find out, and never
remove quarantine attributes or change platform security settings.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from recon_attack_surface_discovery.shared.errors import ToolInterruptedError


def check_macos_quarantine(path: Path) -> None:
    """Stop before probing an existing runtime if quarantine is present.

    The recursive attribute listing is read-only and does not load any of the
    native modules. Missing candidates are handled by the normal installer.
    This is not a malware scan and does not establish runtime authenticity.
    """
    if sys.platform != "darwin" or not (path.exists() or path.is_symlink()):
        return
    try:
        result = subprocess.run(
            ["/usr/bin/xattr", "-r", "-s", str(path)],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolInterruptedError(
            f"Unable to inspect macOS runtime attributes: {path}. "
            "No tool was started. Check OS security diagnostics before retrying."
        ) from exc
    if result.returncode != 0:
        raise ToolInterruptedError(
            f"Unable to inspect macOS runtime attributes: {path} "
            f"(xattr exit {result.returncode}). No tool was started."
        )
    for line in result.stdout.splitlines():
        if line.rsplit(": ", 1)[-1].strip() == "com.apple.quarantine":
            raise ToolInterruptedError(
                f"macOS quarantine is present in {path}. "
                "No tool was started or modified. Preserve the affected installation "
                "for security review. Use a source-only release in a separate "
                "approved clean directory after review. Do not remove quarantine "
                "attributes or disable platform security."
            )
