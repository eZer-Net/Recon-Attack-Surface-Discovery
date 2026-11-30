import sys
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService
from recon_attack_surface_discovery.shared import RunConfig
from recon_attack_surface_discovery.services.reporting import persist_report
from recon_attack_surface_discovery.services.url_report import build_url_report


class ReconExportTests(unittest.TestCase):
    def test_export_port_state_filters_preserve_bindings_and_raw_data(self):
        raw_ports = [{"port": i, "protocol": "tcp", "status": state} for i, state in enumerate(("open", "filtered", "closed", "unknown"), 80)]
        for mode, expected in [("open", {"open"}), ("filtered", {"filtered"}), ("open-filtered", {"open", "filtered"}), ("all", {"open", "filtered", "closed", "unknown"})]:
            with self.subTest(mode=mode):
                report = {"summary": {"port-state-filter": mode}, "ips": [{"ip": "192.0.2.1", "domains": [{"target": "example.com"}], "result-ports": raw_ports}]}
                payload = PipelineOrchestratorService().build_recon_import_payload(report)
                self.assertEqual({port["state"] for port in payload["assets"][0]["ports"]}, expected)
                self.assertEqual({binding["port"] for binding in payload["portBindings"]}, {80} if "open" in expected else set())
                self.assertEqual(len(report["ips"][0]["result-ports"]), 4)
                self.assertEqual(set(payload), {"assets", "relations", "portBindings", "unresolvedPorts"})

    def test_full_scan_selection_alias(self):
        config = RunConfig(ports=[], full_scan=True)
        self.assertEqual(config.ports_csv, "-")
        self.assertEqual(config.ports_display, "full scan (1-65535)")

    def test_recon_export_without_url_assets(self):
        report = {
            "summary": {},
            "ips": [{
                "ip": "198.51.100.27",
                "input-ip-assets": [{"target": "198.51.100.27", "notes": "API gateway VIP"}],
                "domains": [{"target": "example.com", "result-httpx": [{"status-code": 200}]}],
                "subdomains": [{"target": "api.example.com", "result-httpx": [{"status-code": 201}]}],
                "result-cdncheck": [],
                "result-ports": [
                    {"port": 80, "protocol": "tcp", "status": "open", "service": "nginx"},
                    {"port": 443, "protocol": "tcp", "status": "open", "service": "HTTPS"},
                ],
            }],
            "unresolved-assets": [],
            "unmapped-assets": [],
        }
        payload = PipelineOrchestratorService().build_recon_import_payload(report)
        self.assertEqual(set(payload), {"assets", "relations", "portBindings", "unresolvedPorts"})
        self.assertEqual([asset["type"] for asset in payload["assets"]], ["ip", "domain", "subdomain"])
        self.assertEqual(payload["assets"][1]["statusCode"], 200)
        self.assertEqual(payload["assets"][2]["statusCode"], 201)
        self.assertTrue(any(r["relationType"] == "HOSTS" for r in payload["relations"]))
        self.assertTrue(any(r["relationType"] == "HAS_SUBDOMAIN" for r in payload["relations"]))
        self.assertTrue(all(r["relationType"] in {"HOSTS", "HAS_SUBDOMAIN"} for r in payload["relations"]))
        self.assertTrue(all(b["bindingSource"] == "MANUAL" for b in payload["portBindings"]))
        self.assertEqual(payload["assets"][0]["notes"], "found: API gateway VIP | status: Unknown")
        self.assertEqual(payload["assets"][1]["notes"], "found: pipeline discovery | status: Unknown")

    def test_recon_export_prefers_cdncheck_over_unknown(self):
        report = {
            "summary": {},
            "ips": [{
                "ip": "198.51.100.27",
                "input-ip-assets": [{"target": "198.51.100.27", "notes": "edge"}],
                "domains": [],
                "subdomains": [],
                "result-cdncheck": [{"type": "cdn", "provider": "Cloudflare"}],
                "result-ports": [],
            }],
            "unresolved-assets": [],
            "unmapped-assets": [],
        }
        payload = PipelineOrchestratorService().build_recon_import_payload(report)
        self.assertEqual(payload["assets"][0]["notes"], "found: edge | status: Cloudflare")

    def test_canonical_export_relation_and_port_fields(self):
        payload = PipelineOrchestratorService().build_recon_import_payload({"ips": [{
            "ip": "192.0.2.1", "domains": [{"target": "example.com"}],
            "subdomains": [{"target": "api.example.com"}, {"target": "v1.api.example.com"}],
            "result-ports": [{"port": 443, "protocol": "TCP", "status": "open", "service": "x" * 180},
                             {"port": 443, "protocol": "tcp", "status": "filtered"},
                             {"port": 80, "status": "unexpected"}, {"port": 99999, "status": "open"}]
        }]})
        self.assertEqual(payload["unresolvedPorts"], [{"assetId": 1, "port": 80, "protocol": "tcp", "state": "unknown"}])
        self.assertEqual(len(payload["assets"][0]["ports"]), 2)
        ports_by_number = {port["port"]: port for port in payload["assets"][0]["ports"]}
        self.assertEqual(len(ports_by_number[443]["service"]), 160)
        self.assertEqual(ports_by_number[443]["state"], "open")
        self.assertEqual(ports_by_number[80]["state"], "unknown")
        by_id = {asset["id"]: asset for asset in payload["assets"]}
        for relation in payload["relations"]:
            if relation["relationType"] == "HAS_SUBDOMAIN":
                self.assertEqual(by_id[relation["parentAssetId"]]["type"], "domain")
        self.assertEqual(sum(r["isPrimary"] for r in payload["relations"] if r["childAssetId"] == 4), 1)

    def test_recon_notes_include_cloud_provider(self):
        report = {
            "summary": {},
            "ips": [{
                "ip": "203.0.113.10",
                "input-ip-assets": [{"target": "203.0.113.10", "notes": "theHarvester ips; theHarvester"}],
                "domains": [],
                "subdomains": [{"target": "api.example.com", "notes": "theHarvester hosts; Certificate Transparency; certificate-transparency"}],
                "result-cdncheck": [{"type": "waf", "provider": "cloudflare"}],
                "result-ports": [{"status": "not-scanned", "reason": "waf detected: cloudflare"}],
            }],
            "unresolved-assets": [],
            "unmapped-assets": [],
        }
        payload = PipelineOrchestratorService().build_recon_import_payload(report)
        self.assertEqual(payload["assets"][0]["notes"], "found: theHarvester ips | status: Cloudflare | port scan: not performed | reason: waf detected: cloudflare")
        self.assertEqual(payload["assets"][1]["notes"], "found: theHarvester hosts, Certificate Transparency (crt.sh) | status: Cloudflare")

    def test_canonical_file_contains_observed_urls_and_valid_bindings(self):
        report = {"ips": [{"ip": "192.0.2.1", "domains": [{"target": "example.test"}],
                            "subdomains": [{"target": "api.example.test"}],
                            "result-ports": [{"port": 443, "protocol": "tcp", "status": "open"},
                                             {"port": 80, "protocol": "tcp", "status": "filtered"}]}],
                  "web-observations": {"observations": [
                      {"value": "https://api.example.test/Docs", "kind": "navigation-url", "scope-status": "in-scope", "validation-status": "http-200"},
                      {"value": "https://api.example.test/docs", "kind": "navigation-url", "scope-status": "in-scope", "validation-status": "http-403"},
                      {"value": "https://api.example.test/missing", "kind": "navigation-url", "scope-status": "in-scope", "validation-status": "http-404"},
                      {"value": "https://api.example.test/unseen", "kind": "navigation-url", "scope-status": "in-scope", "validation-status": "observed"},
                      {"value": "http://api.example.test/docs", "kind": "navigation-url", "scope-status": "in-scope", "validation-status": "http-200"},
                  ]}}
        url_report = build_url_report(report, None)
        before = json.dumps(report, sort_keys=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            persist_report(report, path, url_report=url_report, canonical=True)
            payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(json.dumps(report, sort_keys=True), before)
        self.assertEqual(set(payload), {"assets", "relations", "portBindings"})
        assets = {asset["id"]: asset for asset in payload["assets"]}
        urls = {asset["value"]: asset for asset in assets.values() if asset["type"] == "url"}
        self.assertEqual(set(urls), {"https://api.example.test/Docs", "https://api.example.test/docs", "http://api.example.test/docs"})
        self.assertEqual(urls["https://api.example.test/docs"]["statusCode"], 403)
        url_ids = {asset["id"] for asset in urls.values()}
        self.assertEqual({r["childAssetId"] for r in payload["relations"] if r["relationType"] == "HAS_URL"}, url_ids)
        for r in payload["relations"]:
            self.assertIn(r["parentAssetId"], assets)
            self.assertIn(r["childAssetId"], assets)
            if r["relationType"] == "HAS_URL":
                self.assertEqual(assets[r["parentAssetId"]]["type"], "subdomain")
        for asset_id in assets:
            self.assertLessEqual(sum(r["isPrimary"] for r in payload["relations"] if r["childAssetId"] == asset_id), 1)
        inferred = [b for b in payload["portBindings"] if b["bindingSource"] == "URL_INFERRED"]
        self.assertEqual({b["assetId"] for b in inferred}, {urls["https://api.example.test/Docs"]["id"], urls["https://api.example.test/docs"]["id"]})
        for b in payload["portBindings"]:
            owner = assets[b["ipAssetId"]]
            self.assertEqual(owner["type"], "ip")
            self.assertTrue(any((p["port"], p["protocol"]) == (b["port"], b["protocol"]) for p in owner["ports"]))
        self.assertEqual({p["state"] for p in assets[1]["ports"]}, {"open", "filtered"})

    def test_duplicate_ip_groups_keep_ports_and_valid_bindings(self):
        payload = PipelineOrchestratorService().build_recon_import_payload({"ips": [
            {"ip": "192.0.2.1", "domains": [{"target": "example.test"}],
             "result-ports": [{"port": 80, "status": "open"}]},
            {"ip": "192.0.2.1", "subdomains": [{"target": "api.example.test"}],
             "result-ports": [{"port": 443, "status": "open"}, {"port": 80, "status": "filtered"}]},
        ]})
        ip_assets = [asset for asset in payload["assets"] if asset["type"] == "ip"]
        self.assertEqual(len(ip_assets), 1)
        self.assertEqual({(p["port"], p["state"]) for p in ip_assets[0]["ports"]}, {(80, "open"), (443, "open")})
        self.assertEqual({b["port"] for b in payload["portBindings"]}, {80, 443})
        self.assertEqual(payload["unresolvedPorts"], [])

    def test_oversized_canonical_file_retains_every_asset(self):
        report = {"unresolved-assets": [{"target": f"host{i}.example.test", "target-type": "subdomain"} for i in range(2001)]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            with self.assertRaisesRegex(ValueError, "assets exceeds 2000"):
                persist_report(report, path, canonical=True)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["assets"]), 2001)
            self.assertEqual(set(payload), {"assets", "relations", "portBindings"})

    def test_port_bindings_include_only_open_ports(self):
        bindings = []
        ports = [
            {"port": 80, "protocol": "tcp", "state": "open"},
            {"port": 443, "protocol": "tcp", "state": "filtered"},
            {"port": 8080, "protocol": "tcp", "state": "unknown"},
        ]
        PipelineOrchestratorService().append_host_port_bindings(bindings, 2, 1, ports)
        self.assertEqual(bindings, [{
            "assetId": 2, "ipAssetId": 1, "port": 80,
            "protocol": "tcp", "bindingSource": "MANUAL",
        }])


if __name__ == "__main__":
    unittest.main()
