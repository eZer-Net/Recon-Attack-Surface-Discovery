"""Regression coverage for portable release packaging and macOS preflight."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from recon_attack_surface_discovery.infrastructure.runtime_guard import check_macos_quarantine
from recon_attack_surface_discovery.services.tool_service import ToolService
from recon_attack_surface_discovery.shared.errors import ToolInterruptedError


class MacOSQuarantineTests(unittest.TestCase):
    def test_quarantined_nested_extension_is_rejected_without_execution(self):
        with tempfile.TemporaryDirectory() as td:
            venv = Path(td) / ".venv"
            extension = venv / "lib" / "_multidict.cpython-314-darwin.so"
            extension.parent.mkdir(parents=True)
            extension.write_bytes(b"fixture only")
            result = subprocess.CompletedProcess([], 0, f"{extension}: com.apple.quarantine\n", "")
            with patch("recon_attack_surface_discovery.infrastructure.runtime_guard.sys.platform", "darwin"), patch("recon_attack_surface_discovery.infrastructure.runtime_guard.subprocess.run", return_value=result) as run:
                with self.assertRaisesRegex(ToolInterruptedError, "No tool was started or modified"):
                    check_macos_quarantine(venv)
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0], ["/usr/bin/xattr", "-r", "-s", str(venv)])
            self.assertEqual(extension.read_bytes(), b"fixture only")

    def test_clean_attributes_are_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            result = subprocess.CompletedProcess([], 0, f"{td}: com.apple.provenance\n", "")
            with patch("recon_attack_surface_discovery.infrastructure.runtime_guard.sys.platform", "darwin"), patch("recon_attack_surface_discovery.infrastructure.runtime_guard.subprocess.run", return_value=result):
                check_macos_quarantine(Path(td))

    def test_inspection_failure_stops_before_probe(self):
        with tempfile.TemporaryDirectory() as td:
            result = subprocess.CompletedProcess([], 1, "", "permission denied")
            with patch("recon_attack_surface_discovery.infrastructure.runtime_guard.sys.platform", "darwin"), patch("recon_attack_surface_discovery.infrastructure.runtime_guard.subprocess.run", return_value=result):
                with self.assertRaisesRegex(ToolInterruptedError, "xattr exit 1"):
                    check_macos_quarantine(Path(td))

    def test_other_platform_does_not_call_xattr(self):
        with tempfile.TemporaryDirectory() as td:
            with patch("recon_attack_surface_discovery.infrastructure.runtime_guard.sys.platform", "linux"), patch("recon_attack_surface_discovery.infrastructure.runtime_guard.subprocess.run") as run:
                check_macos_quarantine(Path(td))
                run.assert_not_called()

    def test_local_harvester_environment_checked_before_help(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "theHarvester"
            (repo / ".venv/bin").mkdir(parents=True)
            base = Path(td) / "brew/bin/python3.14"
            base.parent.mkdir(parents=True)
            base.touch()
            (repo / ".venv/bin/python").symlink_to(base)
            (repo / ".venv/pyvenv.cfg").write_text(f"home = {base.parent}\n")
            service = ToolService()
            with patch("recon_attack_surface_discovery.services.tool_service.is_macos", return_value=True), patch.object(service, "homebrew_python_path", return_value=base), patch("recon_attack_surface_discovery.services.tool_service.check_macos_quarantine", side_effect=ToolInterruptedError("blocked")) as guard, patch("recon_attack_surface_discovery.services.tool_service.subprocess.run") as run:
                with self.assertRaisesRegex(ToolInterruptedError, "blocked"):
                    service.probe_tool("theharvester", str(repo))
                guard.assert_called_once_with(repo / ".venv")
                run.assert_not_called()


class SourceReleaseTests(unittest.TestCase):
    def test_installed_dependencies_are_never_packaged(self):
        spec = importlib.util.spec_from_file_location("build_release", ROOT / "scripts/build-release.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "project"
            paths = ("install.sh", "recon-attack-surface-discovery", "src/example.py", "bin/.gitkeep", "Results/.gitkeep", "bin/theHarvester/.venv/lib/_multidict.cpython-314-darwin.so", "bin/httpx", "bin/runtime/uv/bin/uv", "Results/real-report.json", "src/__pycache__/example.pyc", "src/nested/.venv/example.py", "src/copied.dylib", ".tmp-downloads/binary.zip")
            for path in paths:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(path)
            (root / "install.sh").chmod(0o755)
            archive_path = Path(td) / "release.zip"
            module.build_archive(root, archive_path)
            with ZipFile(archive_path) as archive:
                self.assertEqual(set(archive.namelist()), {"project/" + path for path in paths[:5]})
                self.assertTrue((archive.getinfo("project/install.sh").external_attr >> 16) & 0o111)
                self.assertIsNone(archive.testzip())
