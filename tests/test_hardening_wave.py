"""Hardening-wave coverage: new behavior, all offline.

Discovered-IP authorization, seed-status admission, wildcard-DNS
demotion and subnet detection, Gobuster strict parsing, two-level
navigation queue, Host header with port, checkpoint persistence without
dashboard limits, DNS worker clamp and the cdncheck-unavailable summary
bucket. No real network: DNS answers are canned, servers are local
fixtures, external tools are mocked.
"""
from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from collections import deque
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.app import cli
from recon_attack_surface_discovery.infrastructure.configuration import get_dns_workers
from recon_attack_surface_discovery.services import reporting as reporting_module
from recon_attack_surface_discovery.services.discovery import active_stage
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService
from recon_attack_surface_discovery.services.standardization import update_runtime_summary
from recon_attack_surface_discovery.services.standardization_stage import (
    merge_additional_assets_into_report,
    run_standardization_stage,
)
from recon_attack_surface_discovery.shared import InputValidationError, RunConfig
from recon_attack_surface_discovery.ui import LiveBlock
from recon_attack_surface_discovery.web_discovery import WebDiscoveryService
from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine, QueueItem
from tests.web_fixture import TEST_DOMAIN, FixtureSite, make_seed, make_policy

DNS_WORKERS_ENV = "RECON_ATTACK_SURFACE_DISCOVERY_DNS_WORKERS"


def quiet_call(*args, **kwargs):
    return None


class CdnOnlyPortGatingTests(unittest.TestCase):
    """Port research has no consent layer: the cdncheck verdict decides."""

    def test_no_concept_left_in_code(self):
        import importlib
        with self.assertRaises(ImportError):
            importlib.import_module("recon_attack_surface_discovery.services.scope.port_authorization")
        standardization = importlib.import_module("recon_attack_surface_discovery.services.standardization")
        self.assertFalse(hasattr(standardization, "research_permission_skip_reason"))
        self.assertFalse(hasattr(standardization, "apply_port_authorizations"))

    def test_clean_miss_is_scannable_fail_closed_on_error(self):
        from recon_attack_surface_discovery.services.standardization import port_scan_skip_reason as reason_for
        self.assertIsNone(reason_for({"ip": "192.0.2.10"}, [{"status": "ok"}]))
        # An empty record list is a completed check with no providers found.
        self.assertIsNone(reason_for({"ip": "192.0.2.10"}, []))
        self.assertEqual(reason_for({"ip": "192.0.2.10"}, [{"status": "error"}]), "cdncheck-unavailable")
        self.assertEqual(
            reason_for({"ip": "192.0.2.10"}, [{"type": "cdn", "provider": "example-cloud"}]),
            "cdn detected: example-cloud",
        )


class SeedStatusCliTests(unittest.TestCase):
    def test_standard_keeps_default_admission(self):
        self.assertIsNone(cli.parse_seed_status_cli("standard"))
        self.assertIsNone(cli.parse_seed_status_cli(""))

    def test_all_admits_every_valid_status(self):
        self.assertEqual(cli.parse_seed_status_cli("all"), list(range(100, 600)))

    def test_exact_codes_and_classes(self):
        self.assertEqual(cli.parse_seed_status_cli("200,403"), [200, 403])
        self.assertEqual(cli.parse_seed_status_cli("2xx 3xx"), list(range(200, 400)))
        self.assertEqual(cli.parse_seed_status_cli("1xx"), list(range(100, 200)))

    def test_invalid_values_raise(self):
        for raw in ("600", "99", "abc", "6xx", "0xx"):
            with self.subTest(raw=raw):
                with self.assertRaises(InputValidationError):
                    cli.parse_seed_status_cli(raw)


def make_seed_report():
    return {"ips": [{"ip": "192.0.2.5", "domains": [], "subdomains": [
        {"target": "app.example.test", "result-httpx": [
            {"url": "http://app.example.test/", "status-code": 403},
            {"url": "http://app.example.test/admin", "status-code": 200},
        ]}]}]}


class WebSeedAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_standard_admission_is_2xx_3xx_only(self):
        seeds = self.orchestrator.collect_web_discovery_seeds(make_seed_report(), "example.test")
        self.assertEqual(len(seeds), 1)
        self.assertEqual(seeds[0].host, "app.example.test")
        self.assertIn("/admin", seeds[0].url)

    def test_widened_admission_admits_configured_statuses(self):
        seeds = self.orchestrator.collect_web_discovery_seeds(
            make_seed_report(), "example.test", seed_status_codes=[403])
        self.assertEqual(len(seeds), 1)
        self.assertNotIn("/admin", seeds[0].url)
        seeds = self.orchestrator.collect_web_discovery_seeds(
            make_seed_report(), "example.test", seed_status_codes=list(range(100, 600)))
        self.assertEqual(len(seeds), 2)


def addrinfo_answer(ip):
    return [(2, 1, 6, "", (ip, 0))]


class WildcardDetectionTests(unittest.TestCase):
    def resolve(self, answers):
        counter = {"n": 0}

        def fake_getaddrinfo(label, *_args, **_kwargs):
            index = counter["n"]
            counter["n"] += 1
            return addrinfo_answer(answers[index % len(answers)])

        return fake_getaddrinfo

    def detect(self, answers):
        counter = {"n": 0}

        def fake_resolve(label, timeout=10.0):
            index = counter["n"]
            counter["n"] += 1
            return [answers[index % len(answers)]]

        with patch.object(active_stage, "resolve_addresses", side_effect=fake_resolve):
            return active_stage.detect_wildcard_dns("example.com")

    def test_shared_address_is_wildcard(self):
        result = self.detect(["198.51.100.7", "198.51.100.7", "198.51.100.7"])
        self.assertEqual(result, ["198.51.100.7"])

    def test_rotating_pool_in_one_subnet_is_wildcard(self):
        result = self.detect(["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(result, ["203.0.113.1", "203.0.113.2", "203.0.113.3"])

    def test_rotating_pool_across_subnets_is_not_wildcard(self):
        self.assertEqual(self.detect(["203.0.113.1", "203.0.114.1", "203.0.115.1"]), [])

    def test_resolution_failure_is_not_wildcard(self):
        with patch.object(active_stage, "resolve_addresses", return_value=[]):
            self.assertEqual(active_stage.detect_wildcard_dns("example.com"), [])


class GobusterParsingTests(unittest.TestCase):
    def run_stage(self, stdout, returncode=0):
        orchestrator = PipelineOrchestratorService()
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "wl.txt"
            wordlist.write_text("www\napi\n", encoding="utf-8")
            completed = subprocess.CompletedProcess([], returncode, stdout, "")
            with patch.object(orchestrator, "count_wordlist_entries", return_value=2), \
                 patch.object(orchestrator, "detect_wildcard_dns", return_value=[]), \
                 patch.object(orchestrator, "run_command_with_live_progress", return_value=completed):
                with redirect_stdout(io.StringIO()):
                    return orchestrator.run_dns_bruteforce_stage("example.com", "gobuster-fake", wordlist)

    def test_only_found_lines_mint_assets(self):
        stdout = (
            "Found: api.example.com\n"
            "Found: WWW.Example.com.\n"
            "error: staging.example.com timed out\n"
        )
        assets = self.run_stage(stdout)
        self.assertEqual(sorted(item["value"] for item in assets), ["api.example.com", "www.example.com"])

    def test_wildcard_signal_skips_stage_even_with_exit_zero(self):
        stdout = "Found: api.example.com\nIP address(es) returned: 203.0.113.9\nreturned the same IP for every domain\n"
        self.assertEqual(self.run_stage(stdout, returncode=0), [])

    def test_wildcard_flag_with_failure_skips_stage(self):
        self.assertEqual(self.run_stage("--wildcard unsupported\n", returncode=1), [])

    def test_clean_output_yields_found_assets(self):
        assets = self.run_stage("Found: api.example.com\n", returncode=0)
        self.assertEqual([item["value"] for item in assets], ["api.example.com"])


def queue_item(url, is_page):
    return QueueItem(
        url=url, is_page=is_page, page_depth=1 if is_page else 0,
        artifact_depth=0, source_url=None, source_type="test",
        discovery_method="link",
    )


class NavigationQueueTests(unittest.TestCase):
    def test_pages_drain_before_artifacts_fifo_within_level(self):
        page_a = queue_item("http://x/1", True)
        page_b = queue_item("http://x/2", True)
        artifact_a = queue_item("http://x/a.js", False)
        artifact_b = queue_item("http://x/b.js", False)
        engine = SimpleNamespace(queue=deque([artifact_a, page_a, artifact_b, page_b]))
        first = NavigationEngine._next_queue_item(engine)
        self.assertTrue(first.is_page)
        self.assertEqual(first.url, "http://x/1")
        second = NavigationEngine._next_queue_item(engine)
        self.assertTrue(second.is_page)
        self.assertEqual(second.url, "http://x/2")
        third = NavigationEngine._next_queue_item(engine)
        self.assertFalse(third.is_page)
        self.assertEqual(third.url, "http://x/a.js")
        fourth = NavigationEngine._next_queue_item(engine)
        self.assertEqual(fourth.url, "http://x/b.js")
        self.assertIsNone(NavigationEngine._next_queue_item(engine))


class HostHeaderPortTests(unittest.TestCase):
    def test_non_default_http_port_is_part_of_host_header(self):
        routes = {
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": "<html><body>ok</body></html>"},
        }
        with FixtureSite(routes) as site:
            policy = make_policy(site)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            service.run(TEST_DOMAIN, [make_seed(site, "/")])
            hits = site.hits_for("/")
        self.assertTrue(hits)
        # The transport dials the verified address, so the origin name and
        # its non-default port must travel in the Host header.
        self.assertTrue(all(hit["host"] == f"{TEST_DOMAIN}:{site.port}" for hit in hits))


class PersistReportLimitTests(unittest.TestCase):
    def oversize_payload(self):
        return {
            "assets": [{"id": index, "value": "192.0.2.1", "type": "ip"} for index in range(2001)],
            "relations": [], "portBindings": [], "unresolvedPorts": [],
        }

    def test_checkpoint_write_ignores_dashboard_limits(self):
        report = {"summary": {}, "ips": [], "unresolved-assets": [], "unmapped-assets": []}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.json"
            with patch.object(reporting_module, "build_recon_import_payload", return_value=self.oversize_payload()):
                # Intermediate checkpoints may legitimately exceed limits.
                reporting_module.persist_report(report, output, enforce_limits=False)
                self.assertTrue(output.is_file())
                self.assertTrue(output.with_name("out_pipeline.json").is_file())
                with self.assertRaises(ValueError):
                    reporting_module.persist_report(report, output)


class DnsWorkersTests(unittest.TestCase):
    def test_default_is_ten(self):
        saved = os.environ.pop(DNS_WORKERS_ENV, None)
        try:
            self.assertEqual(get_dns_workers(), 10)
        finally:
            if saved is not None:
                os.environ[DNS_WORKERS_ENV] = saved

    def test_value_is_clamped(self):
        for raw, expected in (("1", 1), ("7", 7), ("100", 20)):
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {DNS_WORKERS_ENV: raw}):
                    self.assertEqual(get_dns_workers(), expected)

    def test_non_positive_is_rejected(self):
        with patch.dict(os.environ, {DNS_WORKERS_ENV: "0"}):
            with self.assertRaises(InputValidationError):
                get_dns_workers()


class RuntimeSummaryBucketTests(unittest.TestCase):
    def test_cdncheck_unavailable_bucket_counts_only_failed_checks(self):
        report = {"summary": {}, "ips": [
            {"ip": "192.0.2.10"},
            {"ip": "192.0.2.11"},
        ]}
        # A successful check clears the group; an errored one fails closed.
        update_runtime_summary(report, {"192.0.2.10": [{"status": "ok"}], "192.0.2.11": [{"status": "error"}]}, [], [])
        summary = report["summary"]
        self.assertEqual(summary["ip-groups-skipped-by-cdncheck-unavailable"], 1)
        self.assertEqual(summary["ip-groups-skipped-by-cdn"], 0)
        self.assertEqual(summary["cdncheck-matched-ip-groups"], 0)
        self.assertEqual(summary["ports-stage-ran-for-ip-groups"], 0)
        self.assertEqual(summary["httpx-stage-ran-for-targets"], 0)

    def test_cdncheck_unavailable_bucket_ignores_clean_and_missing_checks(self):
        report = {"summary": {}, "ips": [
            {"ip": "192.0.2.10"},
            {"ip": "192.0.2.11"},
        ]}
        # Empty cdn_map: clean misses are scannable, absent entries are
        # annotated elsewhere, neither inflates the unavailable bucket.
        update_runtime_summary(report, {}, [], [])
        summary = report["summary"]
        self.assertEqual(summary["ip-groups-skipped-by-cdncheck-unavailable"], 0)
        self.assertEqual(summary["ip-groups-skipped-by-cdn"], 0)


class MockDnsInput(InputService):
    def __init__(self, answers):
        super().__init__()
        self.answers = answers

    def resolve_host_addresses(self, host):
        return list(self.answers.get(host, []))


def build_stage_orchestrator(answers):
    orchestrator = PipelineOrchestratorService()
    orchestrator.input_service = MockDnsInput(answers)
    orchestrator.get_wildcard_dns_ips = lambda domain: []
    persisted = []
    orchestrator.persist_report = lambda report, path, **kwargs: persisted.append(kwargs)
    return orchestrator, persisted


class StandardizationStageTests(unittest.TestCase):
    def test_unlinked_ip_literal_is_demoted_linked_is_kept(self):
        orchestrator, persisted = build_stage_orchestrator({"app.example.com": ["198.51.100.7"]})
        orchestrator._reverse_dns_in_scope = lambda ip, domain: False
        raw_assets = [
            {"value": "198.51.100.7", "type": "ip"},
            {"value": "203.0.113.9", "type": "ip"},
            {"value": "app.example.com", "type": "subdomain"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            report, _, _, _ = run_standardization_stage(
                orchestrator, raw_assets, RunConfig(ports=[443]), Path(directory) / "out.json",
                target_domain="example.com", LiveBlock=LiveBlock,
            )
        group_ips = {group["ip"] for group in report["ips"]}
        self.assertIn("198.51.100.7", group_ips)
        self.assertNotIn("203.0.113.9", group_ips)
        demoted = [item for item in report["unresolved-assets"] if item.get("reason") == "ip-not-linked-to-target-scope"]
        self.assertEqual([item["target"] for item in demoted], ["203.0.113.9"])
        self.assertEqual(report["summary"]["ip-candidates-demoted-to-observations"], 1)
        self.assertEqual(persisted, [{"enforce_limits": False}])

    def test_reverse_dns_delegation_uses_real_orchestrator(self):
        orchestrator, _ = build_stage_orchestrator({})
        with patch("recon_attack_surface_discovery.services.standardization_stage.socket.gethostbyaddr",
                   return_value=("host.example.com", [], ["198.51.100.99"])):
            self.assertTrue(orchestrator._reverse_dns_in_scope("198.51.100.99", "example.com"))
        with patch("recon_attack_surface_discovery.services.standardization_stage.socket.gethostbyaddr",
                   return_value=("unrelated.test", [], ["198.51.100.99"])):
            self.assertFalse(orchestrator._reverse_dns_in_scope("198.51.100.99", "example.com"))

    def test_reverse_dns_confirmed_ip_is_kept(self):
        orchestrator, _ = build_stage_orchestrator({})
        orchestrator._reverse_dns_in_scope = lambda ip, domain: True
        with tempfile.TemporaryDirectory() as directory:
            report, _, _, _ = run_standardization_stage(
                orchestrator, [{"value": "198.51.100.99", "type": "ip"}], RunConfig(ports=[443]),
                Path(directory) / "out.json", target_domain="example.com", LiveBlock=LiveBlock,
            )
        self.assertEqual([group["ip"] for group in report["ips"]], ["198.51.100.99"])
        self.assertNotIn("ip-candidates-demoted-to-observations", report["summary"])


class WildcardMergeDemotionTests(unittest.TestCase):
    def test_wildcard_only_candidate_is_demoted_to_observation(self):
        orchestrator, _ = build_stage_orchestrator({"app.example.com": ["203.0.113.50"]})
        orchestrator.get_wildcard_dns_ips = lambda domain: ["203.0.113.50"]
        report = {"ips": [], "unresolved-assets": [], "summary": {}}
        stats = merge_additional_assets_into_report(
            orchestrator, report, [{"value": "app.example.com", "type": "subdomain"}],
            RunConfig(ports=[443]), "example.com", "test-source",
        )
        self.assertEqual(stats["accepted"], 0)
        self.assertEqual(stats["unresolved"], 1)
        self.assertEqual(report["ips"], [])
        self.assertEqual(report["unresolved-assets"][0]["reason"], "wildcard-dns-unconfirmed")

    def test_allow_wildcard_candidates_restores_probe_behavior(self):
        orchestrator, _ = build_stage_orchestrator({"app.example.com": ["203.0.113.50"]})
        orchestrator.get_wildcard_dns_ips = lambda domain: ["203.0.113.50"]
        report = {"ips": [], "unresolved-assets": [], "summary": {}}
        stats = merge_additional_assets_into_report(
            orchestrator, report, [{"value": "app.example.com", "type": "subdomain"}],
            RunConfig(ports=[443], allow_wildcard_candidates=True), "example.com", "test-source",
        )
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(stats["unresolved"], 0)
        self.assertEqual(report["unresolved-assets"], [])


if __name__ == "__main__":
    unittest.main()
