import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from recon_attack_surface_discovery.shared import ToolInterruptedError, check_tool_interruption
from recon_attack_surface_discovery.services.tool_service import ToolService
from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService


class SecurityDiagnosticsTests(unittest.TestCase):
    def test_signals_are_not_success(self):
        for code in (-9, -15, 137, 143):
            with self.assertRaises(ToolInterruptedError):
                check_tool_interruption(code, 'example')
        check_tool_interruption(0, 'example')
        check_tool_interruption(1, 'example')

    def test_probe_stops_on_signal_without_retry(self):
        result = subprocess.CompletedProcess([], -9, '', '')
        with patch('subprocess.run', return_value=result) as run:
            with self.assertRaises(ToolInterruptedError):
                ToolService().probe_tool('theharvester', '/example/harvester')
            run.assert_called_once()

    def test_missing_entrypoint_does_not_run_uv(self):
        with tempfile.TemporaryDirectory() as td:
            service = PipelineOrchestratorService()
            with patch.object(service, 'find_executable') as find:
                with self.assertRaises(ToolInterruptedError):
                    service.build_theharvester_command(td, 'example.test', Path(td) / 'report')
                find.assert_not_called()

    def test_interrupted_stage_does_not_create_report(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / 'report'
            service = PipelineOrchestratorService()
            with patch.object(service, 'run_command_with_live_progress', return_value=subprocess.CompletedProcess([], -9, '', '')), redirect_stdout(io.StringIO()):
                with self.assertRaises(ToolInterruptedError):
                    service.run_theharvester_stage('example.test', '/example/harvester', output)
            self.assertFalse(output.with_suffix('.json').exists())

    def test_read_only_inventory(self):
        spec = importlib.util.spec_from_file_location('inventory', ROOT / 'scripts/harvester-inventory.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / '.git').mkdir()
            (repo / '.git/HEAD').write_text('a' * 40)
            (repo / 'uv.lock').write_text('test')
            with patch('subprocess.run') as run:
                result = module.inventory(repo)
                run.assert_not_called()
            self.assertEqual(result['local_commit_unverified'], 'a' * 40)
            self.assertEqual(len(result['files']['uv.lock']['sha256']), 64)
            self.assertEqual(result['files']['.venv/bin/python']['status'], 'missing')

    def test_console_returns_error_for_interrupted_tool(self):
        service = PipelineOrchestratorService()
        with patch.object(service, '_console_main', side_effect=ToolInterruptedError('interrupted')), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(service.console_main([]), 1)
        self.assertIn('TOOL INTERRUPTED', output.getvalue())

    def test_playwright_record_integrity(self):
        import base64
        import hashlib
        spec = importlib.util.spec_from_file_location('inventory', ROOT / 'scripts/harvester-inventory.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            site = repo / '.venv/lib/python3.14/site-packages'
            driver = site / 'playwright/driver/node'
            driver.parent.mkdir(parents=True)
            driver.write_bytes(b'fixture')
            record = site / 'playwright-1.0.dist-info/RECORD'
            record.parent.mkdir()
            digest = base64.urlsafe_b64encode(hashlib.sha256(b'fixture').digest()).decode().rstrip('=')
            record.write_text(f'playwright/driver/node,sha256={digest},7\n')
            with patch('subprocess.run') as run:
                result = module.inventory(repo)['playwright_integrity'][0]['records'][0]
                run.assert_not_called()
            self.assertTrue(result['driver_verified'])
            self.assertEqual(result['issues'], [])
            driver.write_bytes(b'tampered')
            result = module.inventory(repo)['playwright_integrity'][0]['records'][0]
            self.assertFalse(result['driver_verified'])
            self.assertEqual(result['issues'][0]['status'], 'mismatch')
