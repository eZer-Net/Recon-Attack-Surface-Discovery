import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RuntimeIsolationTests(unittest.TestCase):
    def test_launcher_help_does_not_invoke_uv(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / 'uv'
            marker = Path(td) / 'called'
            fake.write_text('#!/bin/sh\ntouch "$UV_TEST_MARKER"\nexit 99\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=td + os.pathsep + os.environ['PATH'], UV_TEST_MARKER=str(marker))
            result = subprocess.run(['bash', str(ROOT / 'recon-attack-surface-discovery'), '--help'], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())

    def test_runtime_info_is_valid_json(self):
        result = subprocess.run(['bash', str(ROOT / 'recon-attack-surface-discovery'), '--runtime-info'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertIn('recon_cli', data)
        self.assertIn('theharvester', data)
        self.assertIn('Read-only', data['note'])

    def test_inventory_identifies_project_managed_runtime(self):
        spec = importlib.util.spec_from_file_location('runtime_inventory', ROOT / 'scripts/runtime-inventory.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime = root / 'bin/runtime/python/cpython-test/bin/python3.14'
            runtime.parent.mkdir(parents=True)
            runtime.write_text('fixture, not executable')
            venv = root / 'bin/theHarvester/.venv'
            (venv / 'bin').mkdir(parents=True)
            (venv / 'bin/python').symlink_to(runtime)
            (venv / 'pyvenv.cfg').write_text('version_info = 3.14\nuv = 0.13.10\n')
            data = module.collect(root)
            self.assertTrue(data['theharvester']['project_managed_python'])
            self.assertEqual(data['theharvester']['venv_config']['version_info'], '3.14')
            self.assertFalse(data['theharvester']['entrypoint_exists'])


class HomebrewRuntimeTests(unittest.TestCase):
    def setUp(self):
        import sys
        sys.path.insert(0, str(ROOT / 'src'))
        from recon_attack_surface_discovery.services.tool_service import ToolService
        from recon_attack_surface_discovery.shared import InstallError
        self.service = ToolService()
        self.error = InstallError

    def test_macos_chooses_formula_not_uv_override(self):
        from unittest.mock import patch
        module = 'recon_attack_surface_discovery.services.tool_service'
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / 'bin/python3.14'
            py.parent.mkdir()
            py.touch()
            def run(args, **kwargs):
                if args == ['/fake/brew', '--prefix', 'python@3.14']:
                    return subprocess.CompletedProcess(args, 0, stdout=td+'\n')
                self.assertEqual(args[0], str(py))
                return subprocess.CompletedProcess(args, 0)
            with patch(module+'.is_macos', return_value=True), patch(module+'.shutil.which', return_value='/fake/brew'), patch(module+'.subprocess.run', side_effect=run), patch.dict(os.environ, {'RECON_HARVESTER_PYTHON':'/fake/uv/python'}):
                self.assertEqual(self.service.theharvester_python(), str(py))

    def test_mismatched_environment_is_preserved_without_execution(self):
        from unittest.mock import patch
        module = 'recon_attack_surface_discovery.services.tool_service'
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            brew = root/'brew/bin/python3.14'
            managed = root/'uv/bin/python3.14'
            for p in (brew, managed):
                p.parent.mkdir(parents=True)
                p.touch()
            repo = root/'theHarvester'
            venv = repo/'.venv'
            (venv/'bin').mkdir(parents=True)
            (venv/'bin/python').symlink_to(managed)
            (venv/'pyvenv.cfg').write_text('home = '+str(managed.parent)+'\n')
            with patch(module+'.is_macos', return_value=True), patch.object(self.service,'homebrew_python_path',return_value=brew), patch(module+'.subprocess.run') as run, patch(module+'.run_command') as command:
                with self.assertRaisesRegex(self.error,'has not been executed or modified'):
                    self.service.probe_tool('theharvester',str(repo))
                with self.assertRaises(self.error):
                    self.service.bootstrap_theharvester_python_env(repo)
                run.assert_not_called()
                command.assert_not_called()
                self.assertEqual((venv/'bin/python').resolve(), managed.resolve())
                self.assertTrue((venv/'pyvenv.cfg').exists())

    def test_clean_macos_sync_preserves_lock_and_disables_python_download(self):
        from unittest.mock import patch
        module = 'recon_attack_surface_discovery.services.tool_service'
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            brew = root/'brew/bin/python3.14'
            brew.parent.mkdir(parents=True)
            brew.touch()
            repo = root/'theHarvester'
            repo.mkdir()
            (repo/'uv.lock').touch()
            def sync(args, **kwargs):
                self.assertEqual(args, ['/fake/uv','sync','--python',str(brew),'--no-dev','--no-managed-python','--no-python-downloads','--locked'])
                venv = repo/'.venv'
                (venv/'bin').mkdir(parents=True)
                (venv/'bin/python').symlink_to(brew)
                (venv/'bin/theHarvester').touch()
                (venv/'pyvenv.cfg').write_text('home = '+str(brew.parent)+'\n')
            with patch(module+'.is_macos',return_value=True), patch.object(self.service,'homebrew_python_path',return_value=brew), patch.object(self.service,'theharvester_python',return_value=str(brew)), patch(module+'.shutil.which',return_value='/fake/uv'), patch(module+'.run_command',side_effect=sync) as command:
                self.service.bootstrap_theharvester_python_env(repo)
                command.assert_called_once()

    def test_darwin_launcher_prefers_homebrew(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            prefix=root/'formula'
            (prefix/'bin').mkdir(parents=True)
            py=prefix/'bin/python3.14'
            py.write_text('#!/bin/sh\nexit 0\n')
            py.chmod(0o755)
            for name, body in {'uname':'echo Darwin','brew':f'echo "{prefix}"','uv':'exit 99'}.items():
                p=root/name
                p.write_text('#!/bin/sh\n'+body+'\n')
                p.chmod(0o755)
            env=dict(os.environ,PATH=td+os.pathsep+os.environ['PATH'],ROOT_DIR=str(ROOT))
            result=subprocess.run(['bash','-c','source "$ROOT_DIR/scripts/runtime.sh"; select_recon_python'],env=env,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),str(py))
