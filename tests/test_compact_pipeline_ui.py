"""Compact console regression: no new requests or changes to report data."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from recon_attack_surface_discovery.ui.scan_view import CompactPipelineView
from recon_attack_surface_discovery.web_discovery import WebDiscoveryService
from tests.web_fixture import FixtureSite, make_policy, make_seed


class CompactPipelineTests(unittest.TestCase):
    def test_stage_has_no_transient_updates_or_commands(self):
        view = CompactPipelineView()
        stream = io.StringIO()
        with redirect_stdout(stream):
            view.begin(1, 'PASSIVE DISCOVERY')
            block = view.block('PIPELINE 1/6 · PASSIVE OSINT / Certificate Transparency', ['command : secret command'])
            block.open()
            for i in range(400):
                block.update(f'[########] running {i}')
            block.close(['status : skipped', 'reason : HTTP Error 502: Bad Gateway'])
            view.finish(['Unique candidates : 12'])
        output = stream.getvalue()
        self.assertEqual(output.count('┌─['), 1)
        self.assertNotIn('\r', output)
        self.assertNotIn('secret command', output)
        self.assertNotIn('running 399', output)
        self.assertRegex(output, r'Unique candidates\s+: 12')
        self.assertIn('HTTP Error 502', output)

    def test_final_counts_come_from_actual_export_and_distinct_urls(self):
        view = CompactPipelineView()
        with redirect_stdout(io.StringIO()) as out:
            view.begin(6, 'REPORT GENERATION')
            view.finish_report({'assets': [{'type': 'ip'}, {'type': 'domain'}, {'type': 'subdomain'}], 'relations': [], 'portBindings': []},
                {'web-observations': {'observations': [
                    {'kind': 'navigation-url', 'scope-status': 'in-scope', 'value': 'https://example.test/a'},
                    {'kind': 'api-reference', 'scope-status': 'in-scope', 'value': 'https://example.test/a'},
                    {'kind': 'external-reference', 'scope-status': 'external', 'value': 'https://external.test/'},
                ]}}, Path('report.json'))
        self.assertIn('IP: 1 | Domain: 1 | Subdomain: 1 | URL: 0', out.getvalue())
        self.assertIn('WEB URL RESULTS', out.getvalue())
        self.assertIn('https://github.com/eZer-Net/pentester-dashboard', out.getvalue())
        self.assertNotIn('external.test', out.getvalue())

    def test_page_summary_tracks_direct_and_artifact_observations(self):
        site = FixtureSite({
            '/robots.txt': {'body': 'User-agent: *\n', 'content_type': 'text/plain'},
            '/': {'body': '<html><script src="/app.js"></script><script>var host="one.example.test";</script></html>'},
            '/app.js': {'body': 'const host="two.example.test"; const ip="8.8.8.8"; const url="https://example.test/example";', 'content_type': 'application/javascript'},
        })
        try:
            policy = make_policy(site, page_depth=0, artifact_depth=1)
            result = WebDiscoveryService(policy=policy, resolver=lambda host: ['127.0.0.1']).run('example.test', [make_seed(site)])
            self.assertEqual(len(result.page_summaries), 1)
            page = result.page_summaries[0]
            self.assertEqual(page.status, 200)
            self.assertEqual(page.artifacts, 1)
            self.assertEqual(page.artifact_counts['subdomain'], 1)
            self.assertEqual(page.artifact_counts['ip'], 1)
            self.assertEqual(page.counts['subdomain'], 2)
            self.assertEqual(page.artifact_counts['url'], 1)
            with redirect_stdout(io.StringIO()) as out:
                CompactPipelineView.render_page(page)
            self.assertIn('200 OK', out.getvalue())
            self.assertIn('From artifacts', out.getvalue())
        finally:
            site.close()

    def test_abort_closes_frame(self):
        view = CompactPipelineView()
        with redirect_stdout(io.StringIO()) as out:
            view.begin(2, 'WEB DISCOVERY')
            view.abort()
        self.assertFalse(view.active)
        self.assertIn('Interrupted or failed', out.getvalue())
        self.assertTrue(out.getvalue().endswith('    └─\n\n'))

    def test_compact_pipeline_preserves_golden_data_and_calls(self):
        from dataclasses import replace
        from recon_attack_surface_discovery.app.workflows import recon
        from tests.test_architecture_finalization import snapshot
        expected = json.loads((ROOT / 'tests/fixtures/architecture_golden.json').read_text())
        original = recon._legacy_dependencies
        for active in (False, True):
            view = CompactPipelineView()
            def compact():
                return replace(original(), block_factory=view.block, block_writer=view.write, pipeline_view=view)
            with patch.object(recon, '_legacy_dependencies', side_effect=compact):
                actual = snapshot(active)
            baseline = expected[str(active).lower()]
            for key in ('import', 'pipeline', 'calls'):
                self.assertEqual(actual[key], baseline[key], key)
            output = actual['console']
            self.assertEqual(output.count('┌─[ PIPELINE '), 5)
            self.assertNotIn('\r', output)
            self.assertNotIn('command ', output)
            self.assertNotIn('[####', output)
