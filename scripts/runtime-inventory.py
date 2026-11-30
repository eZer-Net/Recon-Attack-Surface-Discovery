#!/usr/bin/env python3
"""Read-only runtime inventory, without executing theHarvester or its dependencies."""
import json
import platform
import sys
from pathlib import Path


def collect(root: Path) -> dict:
    repo = root / 'bin' / 'theHarvester'
    venv = repo / '.venv'
    config = venv / 'pyvenv.cfg'
    details = {}
    if config.is_file():
        for line in config.read_text(encoding='utf-8', errors='replace').splitlines():
            key, sep, value = line.partition('=')
            if sep and key.strip() in {'home', 'version_info', 'version', 'implementation', 'uv', 'include-system-site-packages'}:
                details[key.strip()] = value.strip()
    executable = venv / 'bin' / 'python'
    resolved = executable.resolve()
    managed_root = (root / 'bin' / 'runtime' / 'python').resolve()
    return {
        'host': {'os': platform.system(), 'architecture': platform.machine()},
        'recon_cli': {'executable': sys.executable, 'resolved_path': str(Path(sys.executable).resolve()), 'version': platform.python_version()},
        'theharvester': {'venv_config': details, 'interpreter_exists': executable.is_file(), 'interpreter_path': str(resolved), 'project_managed_python': resolved.is_relative_to(managed_root), 'entrypoint_exists': (venv / 'bin' / 'theHarvester').is_file()},
        'note': 'Read-only inventory; no tool execution or malware clearance.'
    }


if __name__ == '__main__':
    print(json.dumps(collect(Path(__file__).resolve().parents[1]), indent=2))
