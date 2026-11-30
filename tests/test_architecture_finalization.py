"""Architecture and compatibility regression tests (no external traffic)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService
from recon_attack_surface_discovery.shared.models import RunConfig


def snapshot(active=False):
    """Same fixture is executed against original archive and refactored code."""
    calls = []
    class MockInput(InputService):
        def resolve_host_addresses(self, host):
            calls.append(["dns", host])
            return ["198.51.100.27"]

    class MockWorkflow(PipelineOrchestratorService):
        def get_wildcard_dns_ips(self, target_domain):
            return []
        def get_httpx_submit_delay(self):
            return 0
        def run_theharvester_stage(self, **kwargs):
            calls.append(["passive", "theHarvester"])
            return ({}, Path(kwargs["raw_output_base_path"]).with_suffix(".json"), [
                {"value": "example.test", "type": "domain"},
                {"value": "api.example.test", "type": "subdomain"},
            ], 0)
        def run_certificate_transparency_stage(self, target_domain):
            calls.append(["passive", "ct"])
            return [{"value": "api.example.test", "type": "subdomain"}]
        def run_httpx_single(self, target, httpx_path):
            calls.append(["httpx", target])
            return {"records": [{"url": f"https://{target}/", "status-code": 200}]}
        def run_dns_bruteforce_stage(self, target_domain, gobuster_path, wordlist):
            calls.append(["active", "mock-gobuster"])
            return [{"value": "new.example.test", "type": "subdomain"}]
        def run_cdncheck_single(self, host, cdncheck_path):
            calls.append(["cdncheck", host])
            return []
        def run_nmap_single(self, host, nmap_path, run_config):
            calls.append(["nmap", host])
            return [{"port": 443, "protocol": "tcp", "status": "open", "service": "HTTPS"}]

    path = "recon_attack_surface_discovery.services.orchestrator_service"
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"NO_COLOR": "1", "FORCE_COLOR": "0"}), \
        patch(path + ".get_httpx_workers", lambda: 1), patch(path + ".get_cdncheck_workers", lambda: 1), \
        patch(path + ".get_ports_workers", lambda: 1):
        work = Path(td)
        wordlist = work / "words.txt"
        wordlist.write_text("new\n", encoding="utf-8")
        output = work / "report.json"
        runner = MockWorkflow(input_service=MockInput())
        config = RunConfig(ports=[443], web_discovery=False,
                           dns_bruteforce_profile="custom" if active else "disabled",
                           dns_wordlist_path=str(wordlist) if active else None)
        stream = io.StringIO()
        with redirect_stdout(stream):
            report = runner.run_pipeline("example.test", {name: "fake" for name in ("theharvester", "httpx", "cdncheck", "nmap", "gobuster")}, config, output, work / "raw", [])
            runner.finalize_report_summary(report)
            runner.persist_report(report, output)
        diagnostic = json.loads((work / "report_pipeline.json").read_text(encoding="utf-8"))
        diagnostic.get("summary", {}).pop("generated-at", None)
        # Events are an explicitly additive diagnostic fix, not part of old contract.
        diagnostic.pop("events", None)
        return json.loads(json.dumps({"import": json.loads(output.read_text(encoding="utf-8")), "pipeline": diagnostic,
                                      "console": stream.getvalue(), "calls": calls}, ensure_ascii=False).replace(td, "<WORK>"))


class ArchitectureFinalizationTests(unittest.TestCase):
    def test_golden_before_after_passive_and_active(self):
        expected = json.loads((ROOT / "tests" / "fixtures" / "architecture_golden.json").read_text(encoding="utf-8"))
        for active in (False, True):
            with self.subTest(active=active):
                self.assertEqual(snapshot(active), expected[str(active).lower()])

    def test_legacy_import_and_entrypoint_aliases(self):
        import importlib
        legacy = importlib.import_module("recon_attack_surface_discovery.services.orchestrator_service")
        current = importlib.import_module("recon_attack_surface_discovery.app.workflows.recon")
        self.assertIs(legacy, current)
        self.assertIs(legacy.PipelineOrchestratorService, current.PipelineOrchestratorService)

    def test_core_import_does_not_load_ui_or_infrastructure(self):
        completed = subprocess.run([sys.executable, "-c",
            "import sys; import recon_attack_surface_discovery.shared.models; "
            "assert not any(k.startswith(('recon_attack_surface_discovery.ui', 'recon_attack_surface_discovery.infrastructure')) for k in sys.modules)"],
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_wiring_uses_distinct_run_state(self):
        from recon_attack_surface_discovery.app.wiring import build_orchestrator
        first, second = build_orchestrator(), build_orchestrator()
        self.assertIsNot(first.events, second.events)
        self.assertIsNot(first.input_service, second.input_service)
        self.assertIsNot(first.tool_service, second.tool_service)
        self.assertIsNot(first.dependencies, second.dependencies)
        self.assertIsNot(first._target_scope, second._target_scope)

    def test_process_runner_without_console(self):
        from recon_attack_surface_discovery.infrastructure.runtime import run_command
        result = run_command([sys.executable, "-c", "print('ok')"], "fixture", check=True)
        self.assertEqual(result.stdout.strip(), "ok")

    def test_event_subscribers_cannot_change_history_or_abort(self):
        from recon_attack_surface_discovery.infrastructure.events import EventBus
        bus = EventBus()
        def mutate(record):
            record["detail"]["nested"]["value"] = 999
            raise RuntimeError("fixture")
        bus.subscribe(mutate)
        bus.emit("test", nested={"value": 1})
        snapshot = bus.snapshot()
        self.assertEqual(snapshot[0]["detail"]["nested"]["value"], 1)
        snapshot[0]["detail"]["nested"]["value"] = 3
        self.assertEqual(bus.snapshot()[0]["detail"]["nested"]["value"], 1)
        self.assertEqual(bus.subscriber_failures, 1)

    def test_events_persist_only_in_diagnostic_json(self):
        from recon_attack_surface_discovery.services.reporting import persist_report
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            report = {"ips": [], "events": [{"type": "fixture"}]}
            persist_report(report, path)
            self.assertNotIn("events", json.loads(path.read_text(encoding="utf-8")))
            self.assertEqual(json.loads(path.with_name("report_pipeline.json").read_text(encoding="utf-8"))["events"], report["events"])

    def test_explicit_denials_do_not_pollute_dashboard(self):
        from recon_attack_surface_discovery.services.graph import build_recon_import_payload
        report = {"scope-admissions": {"httpx-denied": ["external.test"]}, "ips": [
            {"ip": "192.0.2.1", "domains": [{"target": "example.test"}], "subdomains": [{"target": "external.test"}]},
            {"ip": "192.0.2.2", "domains": [{"target": "external.test"}]},
        ], "unresolved-assets": [{"target": "denied.test", "target-type": "domain", "reason": "outside-target-scope"},
                                  {"target": "pending.example.test", "target-type": "subdomain", "reason": "dns-not-resolved"}]}
        original = json.dumps(report, sort_keys=True)
        result = build_recon_import_payload(report)
        self.assertEqual({a["value"] for a in result["assets"]}, {"192.0.2.1", "example.test", "pending.example.test"})
        self.assertEqual(json.dumps(report, sort_keys=True), original)
        ids = {a["id"] for a in result["assets"]}
        self.assertTrue(all(r["parentAssetId"] in ids and r["childAssetId"] in ids for r in result["relations"]))


if __name__ == "__main__":
    unittest.main()
