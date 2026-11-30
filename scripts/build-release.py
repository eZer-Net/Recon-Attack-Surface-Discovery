#!/usr/bin/env python3
"""Build a portable source-only Recon ZIP, never a copy of installed tools."""
from __future__ import annotations

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
SOURCE_DIRS = ("src", "services", "scripts", "tests", "docs", "examples", ".github")
ROOT_FILES = (
    ".dockerignore", ".gitignore", "Dockerfile", "LICENSE", "README.md", "THIRD_PARTY_NOTICES.md",
    "app.py", "main.py", "install.sh", "recon-attack-surface-discovery",
    "pyproject.toml", "requirements.txt",
)
EXCLUDED_NAMES = {
    "__pycache__", ".git", ".venv", "venv", "node_modules", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".DS_Store", "__MACOSX", ".env",
}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".so", ".dylib", ".pyd", ".dll", ".exe"}


def build_archive(root: Path, output: Path) -> None:
    root = root.resolve()
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    sources = [root / name for name in ROOT_FILES]
    for directory in SOURCE_DIRS:
        sources.extend((root / directory).rglob("*"))
    sources.extend((root / "bin/.gitkeep", root / "Results/.gitkeep"))
    with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(set(sources)):
            relative = path.relative_to(root)
            if any(part in EXCLUDED_NAMES or part.endswith(".egg-info") for part in relative.parts):
                continue
            if any(part.upper().startswith(("AGENTS", "CHANGELOG")) or part.upper() == "ARCHITECTURE_FINALIZATION.MD" for part in relative.parts):
                continue
            if path.suffix.lower() in EXCLUDED_SUFFIXES or path == output:
                continue
            # Do not follow any symlink in a release source path.
            if any((root.joinpath(*relative.parts[:n])).is_symlink() for n in range(1, len(relative.parts) + 1)):
                raise ValueError(f"Symlink not permitted in source release: {relative}")
            if path.is_file():
                archive.write(path, f"{root.name}/{relative.as_posix()}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build_archive(ROOT, args.output)
    print(args.output.resolve())


if __name__ == "__main__":
    main()
