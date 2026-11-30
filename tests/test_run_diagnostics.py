"""Regression tests for Unicode failures and local diagnostic journals."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import quote
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from recon_attack_surface_discovery.infrastructure import run_journal, runtime
from recon_attack_surface_discovery.web_discovery import WebDiscoveryService
from recon_attack_surface_discovery.web_discovery.contracts import FetchRequest
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport
from recon_attack_surface_discovery.web_discovery.normalization import canonical_url
from recon_attack_surface_discovery.ui.scan_view import CompactPipelineView
from tests.web_fixture import FixtureSite, make_policy, make_seed


class RunDiagnosticsTests(unittest.TestCase):
    def test_unicode_navigation_and_following_page(self):
        path = '/новости'
        encoded = quote(path)
        with tempfile.TemporaryDirectory() as td:
            site = FixtureSite({'/robots.txt': {'body': 'User-agent: *\n'},
                                '/': {'body': f'<html><a href="{path}">News</a><a href="/other">Other</a></html>'},
                                encoded: {'body': '<html>News</html>'},
                                '/other': {'body': '<html>Other</html>'}})
            try:
                service = WebDiscoveryService(policy=make_policy(site, page_depth=1), resolver=lambda _: ['127.0.0.1'])
                with run_journal.activate(Path(td) / 'run.json') as journal:
                    journal.event('stage-started', 'web-discovery')
                    session = service.open('example.test', [make_seed(site)])
                    try:
                        session.transport.audit = run_journal.web_exchange
                        result = session.run([make_seed(site)])
                        run_journal.web_result(result)
                    finally:
                        session.close()
                    self.assertIn(encoded, site.requested_paths())
                    self.assertIn('/other', site.requested_paths())
                    self.assertEqual(result.stats['pages-processed'], 3)
                    rows = [json.loads(x) for x in (journal.root/'logs/http-exchanges.jsonl').read_text().splitlines()]
                    self.assertTrue(any(r['url'].endswith(encoded) and r['status'] == 200 for r in rows))
                    self.assertTrue((journal.root/'artifacts/web/pages.jsonl').is_file())
                    self.assertTrue((journal.root/'artifacts/web/inventory.jsonl').is_file())
                    self.assertTrue((journal.root/'artifacts/web/coverage.jsonl').is_file())
            finally:
                site.close()

    def test_invalid_header_or_target_does_not_connect(self):
        site = FixtureSite({'/': {'body': 'ok'}})
        client = HttpTransport(make_policy(site))
        try:
            req = FetchRequest(site.url('/невалидный'), 'navigation', 'page', connect_host='127.0.0.1', port=site.port)
            res = client.fetch(req)
            self.assertIsNone(res.status)
            self.assertEqual(res.stop_reason, 'invalid-request-encoding')
            self.assertEqual(site.requested_paths(), [])
            self.assertEqual(client.wire_requests, 0)
        finally:
            client.close()
            site.close()

    def test_url_encoding_preserves_existing_escape_and_query_delimiters(self):
        self.assertEqual(canonical_url('https://example.test/тест%20x?a=б&z=1+2'),
                         'https://example.test/%D1%82%D0%B5%D1%81%D1%82%20x?a=%D0%B1&z=1+2')
        self.assertIsNone(canonical_url('https://example.test/a\nb'))

    def test_run_journal_separates_files_and_redacts_query(self):
        with tempfile.TemporaryDirectory() as td:
            with run_journal.activate(Path(td)/'result.json') as journal:
                journal.event('stage-started', 'web-discovery')
                journal.event('scope-denied', host='external.test')
                journal.artifact('02-web', {'url': 'https://user:secret@example.test/a?sid=private', 'cookie': 'private', 'stdout': 'private'})
                runtime.run_command([sys.executable, '-c', 'print("private")'], 'local-fixture')
                self.assertTrue((journal.root/'logs/commands.jsonl').exists())
                self.assertTrue((journal.root/'logs/scope.jsonl').exists())
                for path in journal.root.rglob('*.jsonl'):
                    self.assertNotIn('private', path.read_text())
                    self.assertNotIn('user:secret', path.read_text())
                    for line in path.read_text().splitlines():
                        self.assertIn('timestamp', json.loads(line))
            self.assertIsNone(run_journal.current())

    def test_web_failure_is_not_reported_as_complete(self):
        view = CompactPipelineView()
        with redirect_stdout(io.StringIO()) as buf:
            view.begin(6, 'REPORT GENERATION')
            view.finish_report({'assets': [], 'relations': [], 'portBindings': []},
                               {'summary': {'web-discovery': {'error': 'UnicodeEncodeError'}}}, Path('run.json'))
        self.assertIn('partial web coverage', buf.getvalue())

    def test_partial_session_keeps_observations_without_promoting_candidates(self):
        site = FixtureSite({'/robots.txt': {'body': 'User-agent: *\n'}, '/': {'body': '<html></html>'}})
        try:
            session = WebDiscoveryService(make_policy(site), resolver=lambda _: ['127.0.0.1']).open('example.test', [make_seed(site)])
            from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine
            from recon_attack_surface_discovery.web_discovery.contracts import Observation
            def fail(engine, seeds):
                engine.ledger.add(Observation('example.test', 'domain', None, 'test', 'test', 0, 0, 'in-scope', 'observed', 'test'))
                raise UnicodeError('fixture')
            try:
                with patch.object(NavigationEngine, 'run', fail):
                    with self.assertRaises(UnicodeError):
                        session.run([make_seed(site)])
                self.assertEqual(len(session.last_partial.observations), 1)
                self.assertEqual(session.last_partial.candidates, [])
                self.assertTrue(session.last_partial.coverage_limits)
            finally:
                session.close()
        finally:
            site.close()

    def test_httpx_report_redacts_sensitive_queries_without_mutating_live_record(self):
        from recon_attack_surface_discovery.services.graph import serialize_httpx_asset
        live = {'target': 'example.test', 'result-httpx': [{'url': 'https://example.test/?sid=private&ordinary=1',
                  'location': '/new?%74oken=private', 'chain': [{'url': 'https://example.test/?token=private'}]}]}
        record = serialize_httpx_asset(live)['result-httpx'][0]
        self.assertNotIn('private', json.dumps(record))
        self.assertIn('ordinary=1', record['url'])
        self.assertIn('private', live['result-httpx'][0]['url'])

    def test_web_blob_capture_is_explicit_and_deduplicated(self):
        from recon_attack_surface_discovery.web_discovery.contracts import FetchResponse
        from hashlib import sha256
        import os
        response = FetchResponse('https://example.test/', 'https://example.test/', 'GET', 200, '1.1',
                                 media_type='text/html', body=b'<html>fixture</html>', complete=True)
        digest = sha256(response.body).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {'RECON_SAVE_WEB_BODIES': '0'}):
                self.assertIsNone(run_journal.RunJournal(Path(td)/'default.json').save_blob(response, digest))
            with patch.dict(os.environ, {'RECON_SAVE_WEB_BODIES': '1'}):
                journal = run_journal.RunJournal(Path(td)/'opt-in.json')
                path = journal.save_blob(response, digest)
                self.assertEqual((journal.root/path).read_bytes(), response.body)
                self.assertEqual(journal.save_blob(response, digest), path)
                self.assertEqual(journal.blob_bytes, len(response.body))
                self.assertEqual(len(list(journal.root.rglob('*.bin'))), 1)

    def test_journals_do_not_change_golden_pipeline_or_calls(self):
        from tests.test_architecture_finalization import snapshot
        expected = json.loads((ROOT/'tests/fixtures/architecture_golden.json').read_text())
        for active in (False, True):
            with tempfile.TemporaryDirectory() as td:
                with run_journal.activate(Path(td)/'run.json') as journal:
                    actual = snapshot(active)
                    self.assertEqual(actual, expected[str(active).lower()])
                    for stage in ('01-passive','02-entry-validation','02-web','03-active-dns','04-graph','05-enrichment'):
                        self.assertTrue((journal.root/f'artifacts/{stage}.jsonl').is_file(), stage)
                    self.assertTrue((journal.root/'logs/pipeline-events.jsonl').is_file())
                    self.assertEqual(journal.failures, 0)
