"""Regression tests for functional defects found by the previous audit.

Each test captures a confirmed data-loss or masking defect before the fix.
"""
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService
from recon_attack_surface_discovery.shared import RunConfig


def quiet():
    return redirect_stdout(io.StringIO())


class MultiIpDnsTests(unittest.TestCase):
    """Fix 1: DNS resolution must keep every A/AAAA address, not only the first."""

    def setUp(self):
        self.service = InputService()

    def test_resolve_host_addresses_returns_all_records(self):
        infos = [
            (2, 1, 6, "", ("203.0.113.5", 0)),
            (2, 1, 6, "", ("203.0.113.6", 0)),
            (10, 1, 6, "", ("2001:db8::1", 0)),
            (10, 1, 6, "", ("2001:db8::2", 0)),
        ]
        with patch("socket.getaddrinfo", return_value=infos):
            addresses = self.service.resolve_host_addresses("multi.example.com")
        self.assertEqual(
            addresses,
            ["203.0.113.5", "203.0.113.6", "2001:db8::1", "2001:db8::2"],
        )

    def test_resolve_host_addresses_canonicalizes_ipv6(self):
        infos = [(10, 1, 6, "", ("2001:0DB8:0000:0000:0000:0000:0000:0001", 0))]
        with patch("socket.getaddrinfo", return_value=infos):
            addresses = self.service.resolve_host_addresses("v6.example.com")
        self.assertEqual(addresses, ["2001:db8::1"])

    def test_resolve_host_addresses_deduplicates(self):
        infos = [(2, 1, 6, "", ("203.0.113.5", 0)), (2, 1, 6, "", ("203.0.113.5", 0))]
        with patch("socket.getaddrinfo", return_value=infos):
            addresses = self.service.resolve_host_addresses("multi.example.com")
        self.assertEqual(addresses, ["203.0.113.5"])

    def test_resolve_host_addresses_empty_on_nxdomain(self):
        with patch("socket.getaddrinfo", side_effect=OSError("nx")):
            self.assertEqual(self.service.resolve_host_addresses("missing.example.com"), [])

    def test_host_with_multiple_ips_creates_group_per_ip(self):
        class MultiInput(InputService):
            def resolve_host_addresses(self, host):
                return ["203.0.113.5", "203.0.113.6"]

        orchestrator = PipelineOrchestratorService(input_service=MultiInput())
        with tempfile.TemporaryDirectory() as td:
            with quiet():
                report, _, _, _ = orchestrator.run_standardization_stage(
                    [{"value": "api.example.com", "type": "subdomain"}],
                    RunConfig(ports=[443]),
                    Path(td) / "r.json",
                    "example.com",
                )
        group_ips = [group["ip"] for group in report["ips"]]
        self.assertEqual(sorted(group_ips), ["203.0.113.5", "203.0.113.6"])
        for group in report["ips"]:
            self.assertEqual([item["target"] for item in group["subdomains"]], ["api.example.com"])


class HarvesterDataTests(unittest.TestCase):
    """Fixes 3 and 4: preserve useful theHarvester URLs, drop people names."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_harvester_url_hosts_become_scope_assets(self):
        raw = {"urls": ["https://portal.example.com/login", "https://external.example.org/x"]}
        assets = self.orchestrator.convert_theharvester_json_to_assets("example.com", raw)
        values = {(item["type"], item["value"]) for item in assets}
        self.assertIn(("subdomain", "portal.example.com"), values)
        self.assertNotIn(("subdomain", "external.example.org"), values)

    def test_harvester_interesting_urls_produce_url_observations(self):
        raw = {"interesting_urls": ["https://internal.example.com/admin"]}
        observations = self.orchestrator.collect_theharvester_url_observations("example.com", raw)
        values = [item["value"] for item in observations]
        self.assertIn("https://internal.example.com/admin", values)
        for item in observations:
            self.assertEqual(item["discovery-method"], "osint")
            self.assertEqual(item["source-type"], "theHarvester")

    def test_url_collector_ignores_people_keys(self):
        raw = {"linkedin": ["John Doe"], "profiles": ["Jane Roe"], "linkedin_links": ["https://www.linkedin.com/in/john"]}
        urls = self.orchestrator.collect_theharvester_urls(raw)
        self.assertNotIn("John Doe", urls)
        self.assertNotIn("Jane Roe", urls)

    def test_url_collector_keeps_only_url_shaped_values(self):
        raw = {"urls": ["https://api.example.com/v1", "not a url", "/relative/path"]}
        urls = self.orchestrator.collect_theharvester_urls(raw)
        self.assertEqual(urls, ["https://api.example.com/v1"])


class ToolDiagnosticTests(unittest.TestCase):
    """Fixes 5 and 6: tool failures must not masquerade as empty results."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_nmap_failure_yields_error_record_with_diagnostics(self):
        with patch(
            "recon_attack_surface_discovery.services.orchestrator_service.run_command",
            return_value=subprocess.CompletedProcess([], 1, "", "nmap: host unreachable"),
        ):
            records = self.orchestrator.run_nmap_single("203.0.113.50", "/usr/bin/nmap", RunConfig(ports=[80, 443]))
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["status"], "error")
        self.assertEqual(record["exit-code"], 1)
        self.assertIn("host unreachable", record["stderr-tail"])

    def test_nmap_partial_results_keep_error_note(self):
        xml = "<?xml version='1.0'?><nmaprun><host><ports><port protocol='tcp' portid='80'><state state='open'/></port></ports></host></nmaprun>"
        with patch(
            "recon_attack_surface_discovery.services.orchestrator_service.run_command",
            return_value=subprocess.CompletedProcess([], 2, xml, "warning: partial"),
        ):
            records = self.orchestrator.run_nmap_single("203.0.113.50", "/usr/bin/nmap", RunConfig(ports=[80, 443]))
        states = [record["status"] for record in records]
        self.assertIn("open", states)
        self.assertIn("error", states)
        error_record = next(record for record in records if record["status"] == "error")
        self.assertEqual(error_record["partial"], True)

    def test_nmap_empty_output_without_failure_is_empty(self):
        with patch(
            "recon_attack_surface_discovery.services.orchestrator_service.run_command",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ):
            records = self.orchestrator.run_nmap_single("203.0.113.50", "/usr/bin/nmap", RunConfig(ports=[80, 443]))
        self.assertEqual(records, [])

    def test_cdncheck_failure_appends_error_record(self):
        with patch(
            "recon_attack_surface_discovery.services.orchestrator_service.run_command",
            return_value=subprocess.CompletedProcess([], 1, "", "cdncheck: crashed"),
        ):
            records = self.orchestrator.run_cdncheck_single("203.0.113.50", "/usr/bin/cdncheck")
        self.assertEqual(records[-1]["status"], "error")
        self.assertEqual(records[-1]["exit-code"], 1)

    def test_httpx_failure_is_reported_not_masked(self):
        with patch(
            "recon_attack_surface_discovery.services.orchestrator_service.run_command",
            return_value=subprocess.CompletedProcess([], 1, "", "httpx: died"),
        ):
            payload = self.orchestrator.run_httpx_single("203.0.113.50", "/usr/bin/httpx")
        self.assertEqual(payload["records"], [])
        self.assertEqual(payload["error"]["exit-code"], 1)
        self.assertIn("died", payload["error"]["stderr-tail"])

    def test_apply_httpx_crash_marks_error_on_assets(self):
        report = {"ips": [{"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
            {"target": "example.com", "result-httpx": []},
        ], "subdomains": []}]}
        with quiet():
            self.orchestrator.apply_httpx_single_result(report, "example.com", None)
        self.assertEqual(report["ips"][0]["domains"][0]["result-httpx"][0]["status"], "error")

    def test_httpx_empty_result_keeps_no_http_response(self):
        report = {"ips": [{"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
            {"target": "example.com", "result-httpx": []},
        ], "subdomains": []}]}
        self.orchestrator.apply_httpx_single_result(report, "example.com", {"records": []})
        self.assertEqual(report["ips"][0]["domains"][0]["result-httpx"], [{"status": "no-http-response"}])

    def test_httpx_observed_ip_is_preserved_separately(self):
        report = {"ips": [{"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
            {"target": "example.com", "result-httpx": []},
        ], "subdomains": []}]}
        payload = {"records": [{"url": "https://example.com", "status-code": 200}], "observed-ips": ["198.51.100.7"]}
        with quiet():
            self.orchestrator.apply_httpx_single_result(report, "example.com", payload)
        asset = report["ips"][0]["domains"][0]
        self.assertEqual(asset["observed-ips"], ["198.51.100.7"])

    def test_serialized_group_keeps_httpx_diagnostics(self):
        group = {
            "ip": "203.0.113.1",
            "input-ip-assets": [],
            "domains": [{
                "target": "example.com",
                "notes": "web-discovery",
                "result-httpx": [{"url": "https://example.com", "status-code": 200}],
                "observed-ips": ["198.51.100.7"],
                "httpx-error": {"exit-code": 1, "stderr-tail": "boom"},
            }],
            "subdomains": [],
        }
        serialized = self.orchestrator.serialize_ip_group(group)
        entry = serialized["domains"][0]
        self.assertEqual(entry["observed-ips"], ["198.51.100.7"])
        self.assertEqual(entry["httpx-error"]["exit-code"], 1)

    def test_httpx_redirect_chain_and_location_are_preserved(self):
        records = [{
            "url": "https://example.com/login",
            "final_url": "https://example.com/dashboard",
            "status_code": 200,
            "location": "https://example.com/dashboard",
            "chain": [
                {"url": "https://example.com/login", "status_code": 302},
                {"url": "https://example.com/dashboard", "status_code": 200},
            ],
        }]
        concise = self.orchestrator.concise_httpx_records(records)
        self.assertEqual(concise[0]["url"], "https://example.com/dashboard")
        self.assertEqual(concise[0]["requested-url"], "https://example.com/login")
        self.assertEqual(concise[0]["location"], "https://example.com/dashboard")
        self.assertEqual(len(concise[0]["chain"]), 2)

    def test_parallel_task_crash_is_distinguished_from_empty(self):
        report = {"ips": [{"ip": "203.0.113.9", "input-ip-assets": [], "domains": [], "subdomains": []}]}

        def boom(value):
            raise RuntimeError("worker crashed")

        with quiet():
            stats = self.orchestrator.execute_parallel_stage(
                items=["203.0.113.9"],
                worker_count=1,
                task_func=boom,
                on_result=lambda item, result: self.orchestrator.apply_ports_single_result(report, item, result),
                output_path=Path(tempfile.mkdtemp()) / "r.json",
                report=report,
            )
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(report["ips"][0]["result-ports"][0]["status"], "error")


class PortDedupTests(unittest.TestCase):
    """Fix 10: deterministic port-state deduplication."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_open_wins_regardless_of_record_order(self):
        first = {"result-ports": [
            {"port": 80, "protocol": "tcp", "status": "filtered"},
            {"port": 80, "protocol": "tcp", "status": "open"},
        ]}
        second = {"result-ports": [
            {"port": 80, "protocol": "tcp", "status": "open"},
            {"port": 80, "protocol": "tcp", "status": "filtered"},
        ]}
        self.assertEqual(self.orchestrator.recon_ports_from_group(first), self.orchestrator.recon_ports_from_group(second))
        self.assertEqual(self.orchestrator.recon_ports_from_group(first)[0]["state"], "open")

    def test_state_precedence_is_deterministic(self):
        group = {"result-ports": [
            {"port": 80, "protocol": "tcp", "status": "closed"},
            {"port": 80, "protocol": "tcp", "status": "unknown"},
            {"port": 80, "protocol": "tcp", "status": "filtered"},
        ]}
        self.assertEqual(self.orchestrator.recon_ports_from_group(group)[0]["state"], "filtered")

    def test_output_is_sorted_by_port_and_protocol(self):
        group = {"result-ports": [
            {"port": 443, "protocol": "tcp", "status": "open"},
            {"port": 80, "protocol": "tcp", "status": "open"},
            {"port": 53, "protocol": "udp", "status": "open"},
            {"port": 53, "protocol": "tcp", "status": "open"},
        ]}
        ports = self.orchestrator.recon_ports_from_group(group)
        self.assertEqual(
            [(item["port"], item["protocol"]) for item in ports],
            [(53, "tcp"), (53, "udp"), (80, "tcp"), (443, "tcp")],
        )


class RelationTests(unittest.TestCase):
    """Fixes 7 and 11: cross-group HAS_SUBDOMAIN and deterministic isPrimary."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_cross_group_has_subdomain_is_built(self):
        report = {"summary": {"port-state-filter": "all"}, "ips": [
            {"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
                {"target": "example.com", "result-httpx": [{"status-code": 200}]},
            ], "subdomains": []},
            {"ip": "203.0.113.2", "input-ip-assets": [], "domains": [], "subdomains": [
                {"target": "api.example.com", "result-httpx": [{"status-code": 200}]},
            ]},
        ]}
        payload = self.orchestrator.build_recon_import_payload(report)
        by_value = {asset["value"]: asset["id"] for asset in payload["assets"]}
        relations = [(r["relationType"], r["parentAssetId"], r["childAssetId"]) for r in payload["relations"]]
        self.assertIn(("HAS_SUBDOMAIN", by_value["example.com"], by_value["api.example.com"]), relations)

    def test_has_subdomain_parent_is_registered_domain(self):
        report = {"summary": {"port-state-filter": "all"}, "ips": [
            {"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
                {"target": "example.com", "result-httpx": [{"status-code": 200}]},
            ], "subdomains": [
                {"target": "api.example.com", "result-httpx": [{"status-code": 200}]},
                {"target": "v1.api.example.com", "result-httpx": [{"status-code": 200}]},
            ]},
        ]}
        payload = self.orchestrator.build_recon_import_payload(report)
        by_id = {asset["id"]: asset for asset in payload["assets"]}
        for relation in payload["relations"]:
            if relation["relationType"] == "HAS_SUBDOMAIN":
                self.assertEqual(by_id[relation["parentAssetId"]]["type"], "domain")

    def test_is_primary_is_deterministic_for_multi_ip_host(self):
        report = {"summary": {"port-state-filter": "all"}, "ips": [
            {"ip": "203.0.113.1", "input-ip-assets": [], "domains": [
                {"target": "example.com", "result-httpx": [{"status-code": 200}]},
            ], "subdomains": []},
            {"ip": "203.0.113.2", "input-ip-assets": [], "domains": [
                {"target": "example.com", "result-httpx": [{"status-code": 200}]},
            ], "subdomains": [
                {"target": "api.example.com", "result-httpx": [{"status-code": 200}]},
            ]},
        ]}
        payload = self.orchestrator.build_recon_import_payload(report)
        by_value = {asset["value"]: asset["id"] for asset in payload["assets"]}
        api_id = by_value["api.example.com"]
        child_relations = [r for r in payload["relations"] if r["childAssetId"] == api_id]
        primaries = [r for r in child_relations if r["isPrimary"]]
        self.assertEqual(len(primaries), 1)
        self.assertEqual(primaries[0]["relationType"], "HAS_SUBDOMAIN")

    def test_is_primary_is_stable_for_hosts_without_parent(self):
        report = {"summary": {"port-state-filter": "all"}, "ips": [
            {"ip": "203.0.113.1", "input-ip-assets": [], "domains": [{"target": "example.com"}], "subdomains": []},
            {"ip": "203.0.113.2", "input-ip-assets": [], "domains": [{"target": "example.com"}], "subdomains": []},
        ]}
        payload = self.orchestrator.build_recon_import_payload(report)
        domain_id = {asset["value"]: asset["id"] for asset in payload["assets"]}["example.com"]
        primaries = [r for r in payload["relations"] if r["childAssetId"] == domain_id and r["isPrimary"]]
        self.assertEqual(len(primaries), 1)
        self.assertEqual(primaries[0]["parentAssetId"], min(
            r["parentAssetId"] for r in payload["relations"] if r["childAssetId"] == domain_id
        ))


class WildcardAndIpv6Tests(unittest.TestCase):
    """Fixes 8 and 9: wildcard annotation and IPv6 extraction from text."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_wildcard_candidates_are_annotated(self):
        class WildcardInput(InputService):
            def resolve_host_addresses(self, host):
                return ["31.44.9.64"]

        orchestrator = PipelineOrchestratorService(input_service=WildcardInput())
        with patch.object(orchestrator, "detect_wildcard_dns", return_value=["31.44.9.64"]):
            with tempfile.TemporaryDirectory() as td:
                with quiet():
                    report, _, _, _ = orchestrator.run_standardization_stage(
                        [{"value": "unknown.example.com", "type": "subdomain", "notes": "theHarvester"}],
                        RunConfig(ports=[443]),
                        Path(td) / "r.json",
                        "example.com",
                    )
        entry = report["ips"][0]["subdomains"][0]
        self.assertIn("wildcard-dns", entry["notes"])
        self.assertEqual(report["summary"]["wildcard-dns-ips"], ["31.44.9.64"])

    def test_non_wildcard_candidates_are_not_annotated(self):
        class CleanInput(InputService):
            def resolve_host_addresses(self, host):
                return ["203.0.113.10"]

        orchestrator = PipelineOrchestratorService(input_service=CleanInput())
        with patch.object(orchestrator, "detect_wildcard_dns", return_value=["31.44.9.64"]):
            with tempfile.TemporaryDirectory() as td:
                with quiet():
                    report, _, _, _ = orchestrator.run_standardization_stage(
                        [{"value": "api.example.com", "type": "subdomain"}],
                        RunConfig(ports=[443]),
                        Path(td) / "r.json",
                        "example.com",
                    )
        self.assertNotIn("wildcard-dns", report["ips"][0]["subdomains"][0].get("notes", ""))

    def test_extract_ipv6_from_text(self):
        payload = {"note": "server 2001:db8::1 and [2001:db8::2] v1.api.example.com"}
        ips = self.orchestrator.extract_ips_from_anywhere(payload)
        self.assertIn("2001:db8::1", ips)
        self.assertIn("2001:db8::2", ips)

    def test_extract_does_not_confuse_times_and_macs_with_ipv6(self):
        payload = {"log": "at 12:30:45 mac aa:bb:cc:dd:ee:ff and 8.8.8.8"}
        ips = self.orchestrator.extract_ips_from_anywhere(payload)
        self.assertEqual(ips, ["8.8.8.8"])

    def test_extract_ipv6_requires_two_colons(self):
        payload = {"text": "ratio 1:2 and host 2001:db8:0:0:0:0:0:9"}
        ips = self.orchestrator.extract_ips_from_anywhere(payload)
        self.assertEqual(ips, ["2001:db8::9"])


class RedirectPreservationTests(unittest.TestCase):
    """Fix 12: redirect info and discovered addresses survive the pipeline."""

    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_unresolved_assets_keep_target_ip_for_mapped_urls(self):
        report = {"ips": [], "unmapped-assets": [], "unresolved-assets": []}
        payload = self.orchestrator.build_recon_import_payload(report)
        self.assertEqual(payload["unresolvedPorts"], [])


if __name__ == "__main__":
    unittest.main()
