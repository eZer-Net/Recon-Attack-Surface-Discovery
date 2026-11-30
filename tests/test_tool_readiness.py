import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from recon_attack_surface_discovery.services.tool_service import ToolService

class ToolReadinessTests(unittest.TestCase):
    def test_wrong_httpx_and_failed_process_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "httpx"
            for script in ("echo 'Usage: httpx [OPTIONS] URL'", "echo 'Current Version: v1.0.0'; exit 1"):
                path.write_text("#!/bin/sh\n" + script + "\n")
                path.chmod(0o755)
                self.assertFalse(ToolService().probe_tool("httpx", str(path))[0])
            path.write_text("#!/bin/sh\necho 'Current Version: v1.0.0'\n")
            self.assertTrue(ToolService().probe_tool("httpx", str(path))[0])
    def test_missing_executable(self):
        self.assertFalse(ToolService().probe_tool("nmap", "/nonexistent/nmap")[0])

    def test_gobuster_new_and_legacy_version_probes(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'gobuster'
            for flag, version in (('--version', 'gobuster version 3.9.0'), ('version', '3.6.0')):
                exe.write_text(f'#!/bin/sh\nif [ "$1" = "{flag}" ]; then echo "{version}"; exit 0; fi\necho "unknown command: $1" >&2; exit 1\n')
                exe.chmod(0o755)
                self.assertEqual(ToolService().probe_tool('gobuster', str(exe)), (True, version))

    def test_gobuster_rejects_failed_version_and_preserves_diagnostics(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'gobuster'
            exe.write_text('#!/bin/sh\necho "gobuster version 3.9.0"\necho "unknown command" >&2\nexit 1\n')
            exe.chmod(0o755)
            valid, detail = ToolService().probe_tool('gobuster', str(exe))
            self.assertFalse(valid)
            self.assertIn('--version: exit 1', detail)
            self.assertIn('unknown command', detail)

    def test_gobuster_install_reuses_existing_valid_binary(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'gobuster'
            exe.write_text('#!/bin/sh\n[ "$1" = --version ] || exit 1\necho "gobuster version 3.9.0"\n')
            exe.chmod(0o755)
            with patch('recon_attack_surface_discovery.services.tool_service.BIN_DIR', Path(td)), patch('shutil.which', return_value=None):
                self.assertEqual(ToolService().resolve_tool('gobuster'), str(exe))
