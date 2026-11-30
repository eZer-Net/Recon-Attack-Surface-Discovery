#!/usr/bin/env python3
"""Project launcher: adds src/ to sys.path and delegates to the app bootstrap."""
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from recon_attack_surface_discovery.app.bootstrap import main  # noqa: E402

console_main = main  # historical launcher import

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
