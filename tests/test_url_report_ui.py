"""Output-only regression: status filtering uses existing evidence, no fetch."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from recon_attack_surface_discovery.services.url_report import build_url_report
from recon_attack_surface_discovery.ui.scan_view import CompactPipelineView


def obs(path, status='observed', kind='navigation-url', scope='in-scope'):
    return {'value': 'https://example.test' + path, 'kind': kind,
            'validation-status': status, 'scope-status': scope}


class URLReportTests(unittest.TestCase):
    def test_only_approved_recorded_http_codes(self):
        report = {'web-observations': {'observations': [
            obs('/ok', 'http-200'), obs('/missing', 'http-404'),
            obs('/unseen'), obs('/error', 'transport-error'),
            obs('/redirect', 'redirect-hop:302'), obs('/asset.js', 'http-200', 'script'),
            obs('/outside', 'http-200', scope='external'),
            obs('/api', 'declared-not-fetched', 'api-reference'),
            obs('/Admin', 'http-200'), obs('/admin', 'http-200'),
        ]}}
        old = json.dumps(report, sort_keys=True)
        result = build_url_report(report, [200, 302])
        self.assertEqual({r['url'] for r in result['urls']},
                         {'https://example.test/ok', 'https://example.test/redirect',
                          'https://example.test/Admin', 'https://example.test/admin'})
        self.assertEqual(json.dumps(report, sort_keys=True), old)
        self.assertEqual(build_url_report(report, [])['urls'], [])
        self.assertNotIn('https://example.test/missing', {r['url'] for r in build_url_report(report, None)['urls']})
        self.assertEqual(build_url_report(report, [404])['urls'], [])
        self.assertEqual(build_url_report(report, None)['excluded-http-status-codes'], [404])

    def test_first_observation_can_be_confirmed_by_existing_journal(self):
        report = {'web-observations': {'observations': [obs('/ok'), obs('/never'), obs('/query?x=2'), obs('/dest'), obs('/api', kind='api-reference')]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'exchanges.jsonl'
            rows = [{'url': 'https://example.test/ok', 'status': 200},
                    {'url': 'https://example.test/query?REDACTED', 'status': 200},
                    {'url': 'https://example.test/other', 'status': 301, 'redirect-target': 'https://example.test/dest'},
                    {'url': 'https://example.test/api', 'status': 403}]
            path.write_text('\n'.join(json.dumps(r) for r in rows))
            result = build_url_report(report, [200, 403], path)
        self.assertEqual({r['url'] for r in result['urls']}, {'https://example.test/ok', 'https://example.test/api'})

    def test_actual_request_status_wins_over_final_response_observation(self):
        report = {'web-observations': {'observations': [obs('/old', 'http-200'), obs('/new', 'http-200')]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'exchanges.jsonl'
            path.write_text('\n'.join(json.dumps(r) for r in [
                {'url': 'https://example.test/old', 'status': 302},
                {'url': 'https://example.test/new', 'status': 200}]))
            result = build_url_report(report, [200], path)
        self.assertEqual([r['url'] for r in result['urls']], ['https://example.test/new'])

    def test_mixed_statuses_keep_non_404_evidence(self):
        report = {'web-observations': {'observations': [obs('/item', 'http-404'), obs('/item', 'http-403')]}}
        result = build_url_report(report, None)
        self.assertEqual(result['urls'][0]['status-codes'], [403])
        self.assertEqual(result['http-urls-with-recorded-status'], 1)

    def test_query_values_are_not_published(self):
        report = {'web-observations': {'observations': [obs('/item?sid=private', 'http-200')]}}
        result = build_url_report(report, [200])
        self.assertNotIn('private', json.dumps(result))
        self.assertTrue(result['urls'][0]['query-redacted'])

    def test_enrichment_explains_zero_and_does_not_claim_closed_ports(self):
        view = CompactPipelineView()
        group = {'result-ports': [{'status': 'not-scanned', 'reason': 'cdncheck-unavailable'}]}
        with redirect_stdout(io.StringIO()) as buf:
            view.begin(5, 'INFRASTRUCTURE ENRICHMENT')
            view.finish_enrichment(2, {'done': 2, 'total': 2}, {'done': 0, 'total': 0}, [group, group], 0)
        text = buf.getvalue()
        self.assertIn('CDNCHECK — SHARED INFRASTRUCTURE', text)
        self.assertIn('Not performed (no eligible IPs)', text)
        self.assertIn('Provider check failed or unavailable: 2', text)
        self.assertIn('unknown port status', text)
        self.assertNotIn('0/0', text)

    def test_final_separates_import_and_matching_urls(self):
        view = CompactPipelineView()
        with redirect_stdout(io.StringIO()) as buf:
            view.begin(6, 'REPORT GENERATION')
            view.finish_report({'assets': [{'type': 'domain'}]}, {}, Path('report.json'),
                               url_report={'observed-url-references': 701, 'matching-url-total': 100},
                               url_path=Path('report_urls.json'), status_filter='200,404')
        text = buf.getvalue()
        self.assertIn('IP: 0 | Domain: 1 | Subdomain: 0 | URL: 0', text)
        self.assertRegex(text, r'Observed URL references\s+: 701')
        self.assertRegex(text, r'URLs matching filter\s+: 100')
        self.assertIn('report_urls.json', text)
        self.assertIn('200,404', text)
        self.assertIn('HTTP 404 is excluded from URL export', text)
        self.assertIn('https://github.com/eZer-Net/pentester-dashboard', text)
