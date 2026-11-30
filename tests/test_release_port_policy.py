"""Port-research gating: purely technical cdncheck decisions.

No permission records, no operator consent, no environment variables:
known CDN/cloud/WAF infrastructure is never scanned and a missing or
failed provider check fails closed. No real network or scanner processes.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
import subprocess

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from recon_attack_surface_discovery.services.standardization import (
    apply_cdncheck_single_result, initialize_port_scan_notes, port_scan_skip_reason,
)
from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService


class ReleasePortPolicyTests(unittest.TestCase):
    def make_report(self):
        return {'ips': [
            {'ip': '192.0.2.1', 'domains': [{'target': 'example.test'}]},
            {'ip': '192.0.2.2', 'input-ip-assets': [{'target': '192.0.2.2', 'origin': 'discovery'}]},
            {'ip': '192.0.2.3', 'input-ip-assets': [{'target': '192.0.2.3', 'origin': 'user-input'}]},
            {'ip': '192.0.2.4', 'subdomains': [{'target': 'api.example.test'}]},
        ]}

    def test_no_permission_records_or_env_gating_remain(self):
        from recon_attack_surface_discovery.services import standardization
        report = self.make_report()
        # The legacy permission concepts are gone from the codebase.
        self.assertFalse(hasattr(standardization, 'research_permission_skip_reason'))
        self.assertFalse(any('research-permission' in group for group in report['ips']))
        self.assertNotIn('RECON_AUTHORIZED_PORT_SCAN_IPS', os.environ)

    def test_clean_miss_is_scannable_and_cloud_is_always_skipped(self):
        report = self.make_report()
        cdn = {}
        apply_cdncheck_single_result(report, cdn, '192.0.2.1', [])
        apply_cdncheck_single_result(report, cdn, '192.0.2.2', [])
        apply_cdncheck_single_result(report, cdn, '192.0.2.3', [{'type': 'cdn', 'provider': 'example-cloud'}])
        apply_cdncheck_single_result(report, cdn, '192.0.2.4', [{'status': 'error'}])
        reasons = [port_scan_skip_reason(g, cdn[g['ip']]) for g in report['ips']]
        # Every non-CDN IP with a successful check is scanned, whatever
        # its origin (linked host, discovery input, user input).
        self.assertIsNone(reasons[0])
        self.assertIsNone(reasons[1])
        self.assertEqual(reasons[2], 'cdn detected: example-cloud')
        # A failed check never pretends to be a clean miss.
        self.assertEqual(reasons[3], 'cdncheck-unavailable')

    def test_failed_cdncheck_fails_closed(self):
        report = self.make_report()
        self.assertEqual(port_scan_skip_reason(report['ips'][0], [{'status': 'error'}]), 'cdncheck-unavailable')

    def test_unattempted_group_is_annotated_not_scanned(self):
        report = self.make_report()
        initialize_port_scan_notes(report, {}, [])
        for group in report['ips']:
            self.assertEqual(group['result-ports'],
                             [{'status': 'not-scanned', 'reason': 'not-eligible-for-port-scan'}])

    def test_malformed_cdn_output_is_not_a_clean_miss(self):
        runner = PipelineOrchestratorService()
        with patch('recon_attack_surface_discovery.services.orchestrator_service.run_command',
                   return_value=subprocess.CompletedProcess([], 0, 'not-json', '')):
            self.assertEqual(runner.run_cdncheck_single('192.0.2.1', 'fake'),
                             [{'status': 'error', 'reason': 'cdncheck-invalid-output'}])

if __name__ == '__main__':
    unittest.main()
