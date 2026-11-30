"""Web discovery pipeline integration tests.

Covers seed construction, the discovery stage against a local fixture,
candidate standardization merging into IP groups, and a full e2e run with
the real web-discovery engine (network strictly local).
"""
import io
import json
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
from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryResult
from tests.web_fixture import FixtureSite


def silent(func):
    def wrapper(*args, **kwargs):
        with redirect_stdout(io.StringIO()):
            return func(*args, **kwargs)
    return wrapper


class SeedCollectionTests(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def report_with(self, httpx_records, url_observations=None):
        return {
            "ips": [{
                "ip": "198.51.100.7",
                "input-ip-assets": [],
                "domains": [{"target": "example.com", "result-httpx": httpx_records}],
                "subdomains": [],
            }],
            "theharvester-url-observations": url_observations or [],
        }

    def test_validated_httpx_urls_become_seeds(self):
        report = self.report_with([
            {"url": "https://api.example.com/login", "status-code": 200},
            {"url": "https://api.example.com/health", "status-code": 302},
            {"url": "https://api.example.com/missing", "status-code": 404},  # not a seed
            {"url": "http://external.example.org/x", "status-code": 200},    # out of scope
        ])
        seeds = self.orchestrator.collect_web_discovery_seeds(report, "example.com")
        values = [seed.url for seed in seeds]
        self.assertIn("https://api.example.com/login", values)
        self.assertIn("https://api.example.com/health", values)
        self.assertNotIn("https://api.example.com/missing", values)
        self.assertNotIn("http://external.example.org/x", values)
        self.assertTrue(all(seed.source_type == "validated-httpx" for seed in seeds))

    def test_in_scope_osint_urls_become_seeds(self):
        report = self.report_with([], [
            {"value": "https://api.example.com/console", "scope-status": "in-scope"},
            {"value": "https://elsewhere.example.net/x", "scope-status": "in-scope"},
            {"value": "https://api.example.com/dup", "scope-status": "external"},
        ])
        seeds = self.orchestrator.collect_web_discovery_seeds(report, "example.com")
        self.assertEqual([seed.url for seed in seeds], ["https://api.example.com/console"])
        self.assertEqual(seeds[0].source_type, "osint")

    def test_duplicate_urls_across_sources_are_single_seed(self):
        report = self.report_with(
            [{"url": "https://api.example.com/", "status-code": 200}],
            [{"value": "https://api.example.com/", "scope-status": "in-scope"}],
        )
        seeds = self.orchestrator.collect_web_discovery_seeds(report, "example.com")
        self.assertEqual(len(seeds), 1)

    def test_tracking_parameters_do_not_multiply_seeds(self):
        report = self.report_with([
            {"url": "https://api.example.com/p?utm_source=a", "status-code": 200},
            {"url": "https://api.example.com/p?utm_source=b", "status-code": 200},
        ])
        seeds = self.orchestrator.collect_web_discovery_seeds(report, "example.com")
        self.assertEqual(len(seeds), 1)


class WebStageTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<a href="/about">about</a><script>var api = "api.example.test";</script>'},
            "/about": {"body": "<html><body>about</body></html>"},
        })
        # .test never resolves in real DNS; the pipeline must see the fixture.
        self.resolver_patch = patch.object(
            InputService, "resolve_host_addresses", lambda self, host: ["127.0.0.1"]
        )
        self.resolver_patch.start()

    def tearDown(self):
        self.resolver_patch.stop()
        self.site.close()

    def fake_report(self):
        return {
            "ips": [{
                "ip": "127.0.0.1",
                "input-ip-assets": [],
                "domains": [{
                    "target": "example.test",
                    "result-httpx": [{"url": self.site.url("/"), "status-code": 200}],
                }],
                "subdomains": [],
            }],
        }

    @silent
    def test_disabled_stage_records_summary_and_skips(self):
        orchestrator = PipelineOrchestratorService()
        report = self.fake_report()
        run_config = RunConfig(ports=[80], web_discovery=False)
        result = orchestrator.run_web_discovery_stage(report, "example.test", run_config, Path("/tmp/x.json"))
        self.assertIsNone(result)
        self.assertFalse(report["summary"]["web-discovery"]["enabled"])
        self.assertNotIn("web-observations", report)

    @silent
    def test_stage_runs_real_engine_and_writes_observations(self):
        orchestrator = PipelineOrchestratorService()
        report = self.fake_report()
        run_config = RunConfig(ports=[80], web_page_depth=1, web_artifact_depth=1)
        result = orchestrator.run_web_discovery_stage(report, "example.test", run_config, Path("/tmp/x.json"))
        self.assertIsNotNone(result)
        # The fixture seed page was fetched (plus robots bootstrap).
        self.assertIn("/", self.site.requested_paths())
        # The inline-script host became a candidate.
        self.assertIn("api.example.test", [c.value for c in result.candidates])
        # Report sections are populated.
        self.assertIn("web-observations", report)
        self.assertTrue(report["web-observations"]["observations"])
        self.assertIn("coverage-limits", report["web-observations"])
        self.assertEqual(report["summary"]["web-discovery"]["enabled"], True)
        self.assertEqual(report["summary"]["web-discovery"]["seeds"], 1)

    @silent
    def test_stage_without_seeds_is_skipped(self):
        orchestrator = PipelineOrchestratorService()
        report = {"ips": [{"ip": "198.51.100.7", "input-ip-assets": [], "domains": [], "subdomains": []}]}
        run_config = RunConfig(ports=[80])
        result = orchestrator.run_web_discovery_stage(report, "example.test", run_config, Path("/tmp/x.json"))
        self.assertIsNone(result)
        self.assertEqual(report["summary"]["web-discovery"]["skipped"], "no-validated-web-seeds")

    @silent
    def test_candidate_standardization_merges_into_ip_groups(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return ["203.0.113.10"] if host.endswith(".example.test") else []

        orchestrator = PipelineOrchestratorService(input_service=FakeInputService())
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]), \
             patch.object(orchestrator, "run_httpx_single", return_value={"records": [{"url": "https://api.example.test", "status-code": 200}]}):
            report = self.fake_report()
            web_result = WebDiscoveryResult(
                candidates=[],
                observations=[],
                observed_ips=[],
            )
            # Build a result with candidates through the contracts API.
            from recon_attack_surface_discovery.web_discovery.contracts import AssetCandidate
            web_result.candidates.append(AssetCandidate(
                value="api.example.test", kind="subdomain", source_type="web-discovery",
                source_url=self.site.url("/"), discovery_method="inline-script",
                page_depth=0, artifact_depth=0,
            ))
            run_config = RunConfig(ports=[80])
            stats = orchestrator.run_web_candidate_standardization_stage(
                report, web_result, run_config, Path("/tmp/x.json"), "fake-httpx"
            )

        self.assertEqual(stats["candidates"], 1)
        self.assertEqual(stats["accepted"], 1)
        group = next(g for g in report["ips"] if g["ip"] == "203.0.113.10")
        targets = [entry["target"] for entry in group["subdomains"]]
        self.assertIn("api.example.test", targets)
        entry = next(e for e in group["subdomains"] if e["target"] == "api.example.test")
        notes = str(entry.get("notes", ""))
        self.assertIn("web-discovery", notes)
        # The new target went through HTTPX validation.
        self.assertIn("result-httpx", entry)
        self.assertEqual(report["summary"]["web-discovery-candidates-total"], 1)

    @silent
    def test_unresolved_candidate_recorded_with_reason(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return []

        orchestrator = PipelineOrchestratorService(input_service=FakeInputService())
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            report = self.fake_report()
            from recon_attack_surface_discovery.web_discovery.contracts import AssetCandidate
            web_result = WebDiscoveryResult(candidates=[], observations=[], observed_ips=[])
            web_result.candidates.append(AssetCandidate(
                value="ghost.example.test", kind="subdomain", source_type="web-discovery",
                source_url=None, discovery_method="js-content", page_depth=0, artifact_depth=0,
            ))
            stats = orchestrator.run_web_candidate_standardization_stage(
                report, web_result, RunConfig(ports=[80]), Path("/tmp/x.json"), "fake-httpx"
            )
        self.assertEqual(stats["unresolved"], 1)
        item = next(i for i in report["unresolved-assets"] if i["target"] == "ghost.example.test")
        self.assertEqual(item["reason"], "dns-not-resolved")
        self.assertIn("web-discovery", item["notes"])

    @silent
    def test_observed_ip_stays_diagnostic_observation(self):
        """An observed HTTP-connection IP is a diagnostic record ('actual
        HTTP peer') — it never becomes an active research target on its
        own (policy: observations are not automatically converted into
        assets)."""
        orchestrator = PipelineOrchestratorService(input_service=InputService())
        report = self.fake_report()
        from recon_attack_surface_discovery.web_discovery.contracts import Observation as WebObservation
        web_result = WebDiscoveryResult(candidates=[], observations=[], observed_ips=[])
        web_result.observed_ips.append(WebObservation(
            value="203.0.113.77", kind="ip-address", source_url=None,
            source_type="web-discovery", discovery_method="http-connection",
            page_depth=None, artifact_depth=0, scope_status="in-scope",
            validation_status="observed-connection", classification_reason="ip-observed-during-http",
        ))
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            stats = orchestrator.run_web_candidate_standardization_stage(
                report, web_result, RunConfig(ports=[80]), Path("/tmp/x.json"), "fake-httpx"
            )
        # No asset conversion, no new scan target.
        self.assertEqual(stats["accepted"], 0)
        self.assertFalse(any(g["ip"] == "203.0.113.77" for g in report["ips"]))
        # The observation is preserved with typed provenance.
        observed = report["web-observations"]["observed-ips"]
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["value"], "203.0.113.77")
        self.assertEqual(observed[0]["provenance"], "http-peer")
        self.assertEqual(observed[0]["classification-reason"], "ip-observed-during-http")


class FullPipelineE2ETests(unittest.TestCase):
    """Full run_pipeline with a real Web Discovery stage over the fixture."""

    def test_e2e_pipeline_with_real_web_discovery(self):
        with FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<a href="/about">about</a><script>var api = "api.example.test";</script>'},
            "/about": {"body": "<html><body>about page</body></html>"},
        }) as site:
            class FakeInputService(InputService):
                def resolve_host_addresses(self, host):
                    return ["127.0.0.1"]

            class FakeOrchestrator(PipelineOrchestratorService):
                def run_theharvester_stage(self, **kwargs):
                    return ({}, Path(kwargs["raw_output_base_path"]).with_suffix(".json"), [
                        {"value": "example.test", "type": "domain"},
                    ], 0)
                def run_certificate_transparency_stage(self, target_domain):
                    return []
                def run_httpx_single(self, target, httpx_path):
                    return {"records": [{"url": site.url("/"), "status-code": 200}]}
                def run_cdncheck_single(self, host, cdncheck_path):
                    return []
                def run_nmap_single(self, host, nmap_path, run_config):
                    return [{"port": 80, "protocol": "tcp", "status": "open", "service": "HTTP"}]

            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "report.json"
                orchestrator = FakeOrchestrator(input_service=FakeInputService())
                with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]), \
                     redirect_stdout(io.StringIO()):
                    report = orchestrator.run_pipeline(
                        "example.test",
                        {"theharvester": "fake", "httpx": "fake", "cdncheck": "fake", "nmap": "fake"},
                        RunConfig(ports=[80], dns_bruteforce_profile="disabled",
                                  web_page_depth=2, web_artifact_depth=1),
                        output, Path(directory) / "raw", [],
                    )
                    payload = orchestrator.build_recon_import_payload(report)

                # Contract shape is unchanged.
                self.assertEqual(set(payload), {"assets", "relations", "portBindings", "unresolvedPorts"})
                self.assertEqual(payload["unresolvedPorts"], [])

                # The web-discovered subdomain became an asset.
                api_assets = [a for a in payload["assets"] if a["value"] == "api.example.test"]
                self.assertEqual(len(api_assets), 1)
                self.assertEqual(api_assets[0]["type"], "subdomain")
                # Exported provenance: source label + discovery method.
                self.assertIn("Web Discovery", api_assets[0]["notes"])
                self.assertIn("inline-script", api_assets[0]["notes"])

                # IP-centric relations: the subdomain hangs off the resolved IP.
                asset_id = {a["value"]: a["id"] for a in payload["assets"]}
                hosts_relations = [r for r in payload["relations"] if r["relationType"] == "HOSTS"]
                self.assertTrue(any(
                    r["parentAssetId"] == asset_id["127.0.0.1"]
                    and r["childAssetId"] == asset_id["api.example.test"]
                    for r in hosts_relations
                ))
                has_subdomain = [r for r in payload["relations"] if r["relationType"] == "HAS_SUBDOMAIN"]
                self.assertTrue(any(
                    r["parentAssetId"] == asset_id["example.test"]
                    and r["childAssetId"] == asset_id["api.example.test"]
                    for r in has_subdomain
                ))

                # Diagnostic pipeline.json carries the web observations.
                pipeline_path = output.with_name("report_pipeline.json")
                self.assertTrue(pipeline_path.is_file())
                diagnostic = json.loads(pipeline_path.read_text(encoding="utf-8"))
                self.assertIn("web-observations", diagnostic)
                web_report = diagnostic["web-observations"]
                self.assertTrue(web_report["observations"])
                self.assertIn("coverage-limits", web_report)
                values = {o["value"] for o in web_report["observations"]}
                self.assertIn(site.url("/"), values)
                self.assertIn("api.example.test", values)

                # Summary statistics are present and consistent.
                summary = diagnostic["summary"]
                self.assertTrue(summary["web-discovery"]["enabled"])
                self.assertEqual(summary["web-discovery"]["seeds"], 1)
                self.assertGreaterEqual(summary["web-discovery"]["pages-processed"], 2)
                self.assertEqual(summary["web-discovery-candidates-total"], 1)

                # The observed IP matches the fixture address.
                self.assertEqual(summary["web-discovery"]["observed-ips"], 1)

    def test_e2e_pipeline_with_web_discovery_disabled(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return ["198.51.100.27"]

        class FakeOrchestrator(PipelineOrchestratorService):
            def run_theharvester_stage(self, **kwargs):
                return ({}, Path(kwargs["raw_output_base_path"]).with_suffix(".json"), [
                    {"value": "example.com", "type": "domain"},
                ], 0)
            def run_certificate_transparency_stage(self, target_domain):
                return []
            def run_httpx_single(self, target, httpx_path):
                return {"records": [{"url": f"https://{target}", "status-code": 200}]}
            def run_cdncheck_single(self, host, cdncheck_path):
                return []
            def run_nmap_single(self, host, nmap_path, run_config):
                return [{"port": 443, "protocol": "tcp", "status": "open", "service": "HTTPS"}]

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            orchestrator = FakeOrchestrator(input_service=FakeInputService())
            with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]), \
                 redirect_stdout(io.StringIO()):
                orchestrator.run_pipeline(
                    "example.com",
                    {"theharvester": "fake", "httpx": "fake", "cdncheck": "fake", "nmap": "fake"},
                    RunConfig(ports=[443], web_discovery=False),
                    output, Path(directory) / "raw", [],
                )
            pipeline_path = output.with_name("report_pipeline.json")
            diagnostic = json.loads(pipeline_path.read_text(encoding="utf-8"))
            self.assertFalse(diagnostic["summary"]["web-discovery"]["enabled"])
            self.assertEqual(diagnostic.get("web-observations", {}), {})


if __name__ == "__main__":
    unittest.main()
