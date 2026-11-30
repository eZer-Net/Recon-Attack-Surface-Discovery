"""Tool installation plumbing: GitHub release download and archive unpack.

Used by the tool service as the release-download path before falling
back to ``go install``. Network access is bounded and failures degrade
to ``False`` — installation proceeds through the fallback.
"""
from __future__ import annotations

import json
import platform
import shutil
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Iterable, Optional

from recon_attack_surface_discovery.infrastructure.configuration import USER_AGENT
from recon_attack_surface_discovery.infrastructure.workspace import BIN_DIR, TEMP_DOWNLOADS_DIR
from recon_attack_surface_discovery.shared.errors import InstallError


def download_latest_release_binary(repo: str, binary_name: str) -> bool:
    system_name = platform.system().lower()
    machine = platform.machine().lower()
    os_tokens = {
        "linux": ["linux"],
        "darwin": ["darwin", "macos", "mac_os", "osx"],
    }.get(system_name)
    if not os_tokens:
        return False
    arch_tokens = {
        "x86_64": ["amd64", "x86_64", "x64"],
        "amd64": ["amd64", "x86_64", "x64"],
        "aarch64": ["arm64", "aarch64"],
        "arm64": ["arm64", "aarch64"],
    }.get(machine)
    if not arch_tokens:
        return False

    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:
        return False

    assets = payload.get("assets", []) if isinstance(payload, dict) else []
    matched_url = None
    matched_name = None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", "")).lower()
        if not any(token in name for token in os_tokens):
            continue
        if not any(token in name for token in arch_tokens):
            continue
        if not (name.endswith(".zip") or name.endswith(".tar.gz") or name.endswith(".tgz")):
            continue
        matched_url = asset.get("browser_download_url")
        matched_name = asset.get("name")
        if matched_url:
            break

    if not matched_url or not matched_name:
        return False

    temp_dir = TEMP_DOWNLOADS_DIR
    temp_dir.mkdir(parents=True, exist_ok=True)
    archive_path = temp_dir / str(matched_name)
    try:
        # urlopen with a bounded timeout: a stalled CDN connection must not
        # hang the install stage forever (urlretrieve has no timeout).
        request = urllib.request.Request(str(matched_url), headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=60) as response, archive_path.open("wb") as target:
            shutil.copyfileobj(response, target)
        extract_binary_from_archive(archive_path, binary_name)
        target_path = BIN_DIR / binary_name
        target_path.chmod(0o755)
        return True
    except Exception:
        return False
    finally:
        try:
            archive_path.unlink(missing_ok=True)
        except Exception:
            pass


def extract_binary_from_archive(archive_path: Path, binary_name: str) -> None:
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            member_name = find_archive_member(zf.namelist(), binary_name)
            if not member_name:
                raise InstallError(f"Unable to find {binary_name} in archive {archive_path.name}")
            extracted_path = BIN_DIR / binary_name
            with zf.open(member_name) as source, extracted_path.open("wb") as target:
                shutil.copyfileobj(source, target)
        return

    if archive_path.name.endswith(".tar.gz") or archive_path.name.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            member_name = find_archive_member((member.name for member in tf.getmembers()), binary_name)
            if not member_name:
                raise InstallError(f"Unable to find {binary_name} in archive {archive_path.name}")
            member = tf.getmember(member_name)
            extracted = tf.extractfile(member)
            if extracted is None:
                raise InstallError(f"Unable to extract {binary_name} from archive {archive_path.name}")
            extracted_path = BIN_DIR / binary_name
            with extracted, extracted_path.open("wb") as target:
                shutil.copyfileobj(extracted, target)
        return

    raise InstallError(f"Unsupported archive format: {archive_path.name}")


def find_archive_member(names: Iterable[str], binary_name: str) -> Optional[str]:
    binary_name = binary_name.lower()
    for name in names:
        if Path(name).name.lower() == binary_name:
            return name
    return None
