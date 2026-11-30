"""Offline reporting checks; no network or external tools."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from recon_attack_surface_discovery.services.url_report import build_http_summary
from recon_attack_surface_discovery.infrastructure.run_journal import RunJournal


class HttpSummaryTests(unittest.TestCase):
    def test_status_and_extension_counts_independent_of_export(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = RunJournal(Path(directory) / 'run.json')
            rows = [('https://example.test/a.LOG?x=secret', 403),
                    ('https://example.test/a.LOG?x=secret', 403),
                    ('https://example.test/info', 401),
                    ('https://example.test/file.txt', 404),
                    ('https://example.test/app.js', 200),
                    ('https://example.test/other.private', 500),
                    ('https://example.test/unavailable', None)]
            for url, status in rows:
                journal.http({'url': url, 'status': status})
            with patch('socket.create_connection', side_effect=AssertionError('network')):
                result = build_http_summary(journal.root / 'logs/http-exchanges.jsonl')
            self.assertEqual(result['by-status'], {'200': 1, '401': 1, '403': 2, '500': 1})
            self.assertEqual(result['by-format'], {'js': 1, 'log': 2, 'no-extension': 1, 'other': 1})
            self.assertEqual(result['by-format-and-status']['log'], {'403': 2})
            self.assertEqual(result['without-valid-http-status'], 1)
            self.assertEqual(result['records-read'], 7)
            self.assertEqual(result['with-http-response'], 6)
            self.assertEqual(result['included-http-responses'], 5)
            self.assertEqual(result['excluded-http-responses'], 1)
            self.assertEqual(result['excluded-http-status-codes'], [404])
            self.assertIn('\"status\": 404', (journal.root / 'logs/http-exchanges.jsonl').read_text())
            self.assertEqual(result['source-state'], 'complete')
            self.assertEqual(result['status-filter'], 'not-applied')
            self.assertNotIn('example.test', json.dumps(result))
            self.assertNotIn('secret', json.dumps(result))
            journal.append('artifacts/web/http-status-summary.jsonl', result)
            actual = json.loads((journal.root / 'artifacts/web/http-status-summary.jsonl').read_text())
            self.assertEqual(actual['by-status'], result['by-status'])

    def test_invalid_records_and_status_types(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'http.jsonl'
            path.write_text('broken\n[]\n' + '\n'.join(json.dumps(x) for x in [
                {'url': 'https://example.test/', 'status': True},
                {'url': 'https://example.test/', 'status': '200'},
                {'url': 'not a URL', 'status': 200},
            ]))
            result = build_http_summary(path)
            self.assertEqual(result['invalid-records'], 2)
            self.assertEqual(result['records-read'], 3)
            self.assertEqual(result['without-valid-http-status'], 2)
            self.assertEqual(result['invalid-url-with-response'], 1)
            self.assertEqual(result['source-state'], 'partial-invalid-records')
            self.assertEqual(result['by-status'], {'200': 1})

    def test_missing_and_unreadable_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            self.assertEqual(build_http_summary(path / 'missing')['source-state'], 'journal-missing')
            self.assertEqual(build_http_summary(path)['source-state'], 'journal-read-error')
            self.assertEqual(build_http_summary(path)['with-http-response'], 0)
