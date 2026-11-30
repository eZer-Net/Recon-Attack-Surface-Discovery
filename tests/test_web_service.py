"""WebDiscoveryService facade tests: catalog assembly, statistics, honest
coverage reporting, error surfacing and observed-IP collection."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery import WebDiscoveryService
from tests.web_fixture import FixtureSite, make_policy, make_seed


class CatalogFilteringTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": (
                "<html><head>"
                '<link rel="stylesheet" href="/style.css">'
                '<link rel="icon" href="/favicon.ico">'
                '<script src="/app.js"></script>'
                "</head><body>"
                '<img src="/logo.png">'
                '<a href="/about">about</a>'
                '<script>var api = "api.example.test";</script>'
                "</body></html>"
            )},
            "/about": {"body": "<html><body>about page</body></html>"},
            "/style.css": {"body": "body { color: red; }", "content_type": "text/css"},
            "/favicon.ico": {"body": b"\x00\x01", "content_type": "image/x-icon"},
            "/logo.png": {"body": b"\x89PNG", "content_type": "image/png"},
            "/app.js": {"body": "var x = 1;", "content_type": "application/javascript"},
        })
        self.policy = make_policy(self.site, page_depth=1, artifact_depth=1)
        self.service = WebDiscoveryService(policy=self.policy, resolver=lambda host: ["127.0.0.1"])

    def tearDown(self):
        self.site.close()

    def run_discovery(self):
        return self.service.run("example.test", [make_seed(self.site, "/")])

    def test_static_resources_are_excluded_from_catalog_but_counted(self):
        result = self.run_discovery()
        catalog_values = [o["value"] for o in result.serialized_observations["observations"]]
        # Images, icons and stylesheets stay out of the compact catalog.
        self.assertNotIn(self.site.url("/logo.png"), catalog_values)
        self.assertNotIn(self.site.url("/favicon.ico"), catalog_values)
        # Pages and scripts are relevant.
        self.assertIn(self.site.url("/app.js"), catalog_values)
        self.assertIn(self.site.url("/about"), catalog_values)

    def test_catalog_counters_record_exclusions(self):
        result = self.run_discovery()
        excluded = result.serialized_observations["excluded"]
        self.assertIn("ordinary-static-resource", excluded)
        self.assertGreaterEqual(excluded["ordinary-static-resource"], 3)

    def test_catalog_stays_bounded_by_max_records(self):
        policy = make_policy(self.site, page_depth=0, artifact_depth=0, max_records=3)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        result = service.run("example.test", [make_seed(self.site, "/")])
        self.assertLessEqual(result.serialized_observations["total-unique"], 3)
        self.assertTrue(result.serialized_observations["truncated"])


class StatisticsTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<a href="/about">next</a><script>var h = "api.example.test";</script>'},
            "/about": {"body": "<html><body>ok</body></html>"},
        })

    def tearDown(self):
        self.site.close()

    def run_discovery(self, **policy_overrides):
        policy = make_policy(self.site, **policy_overrides)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        return service.run("example.test", [make_seed(self.site, "/")])

    def test_stats_keys_are_complete(self):
        result = self.run_discovery(page_depth=1)
        for key in (
            "pages-processed", "artifacts-inspected", "address-observations",
            "new-asset-candidates", "relevant-urls", "duplicates", "outside-scope",
            "requests", "transport-errors", "observed-ips", "budget", "budget-limits-hit",
        ):
            self.assertIn(key, result.stats)

    def test_stats_values_match_behavior(self):
        result = self.run_discovery(page_depth=1)
        self.assertEqual(result.stats["pages-processed"], 2)
        self.assertEqual(result.stats["requests"], 3)  # robots + seed + /about
        self.assertEqual(result.stats["observed-ips"], 1)
        self.assertEqual(result.stats["new-asset-candidates"], 1)
        self.assertEqual(result.stats["transport-errors"], 0)
        self.assertEqual(result.stats["budget"]["requests"], 3)

    def test_candidate_value_and_provenance(self):
        result = self.run_discovery(page_depth=0)
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.value, "api.example.test")
        self.assertEqual(candidate.kind, "subdomain")
        self.assertEqual(candidate.discovery_method, "inline-script")
        self.assertEqual(candidate.page_depth, 0)

    def test_observed_ip_recorded_from_connection(self):
        result = self.run_discovery(page_depth=0)
        self.assertEqual([o.value for o in result.observed_ips], ["127.0.0.1"])
        observation = result.observed_ips[0]
        self.assertEqual(observation.kind, "ip-address")
        self.assertEqual(observation.discovery_method, "http-connection")
        self.assertEqual(observation.validation_status, "observed-connection")


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\nDisallow: /hidden\n", "content_type": "text/plain"},
            "/hidden": {"body": "<html><body>no</body></html>"},
            "/": {"body": (
                '<a href="/p1">page</a>'
                '<script src="/big.js"></script>'
                '<a href="/nowhere.example.test/x">ext</a>'
            )},
            "/p1": {"body": '<a href="/p2">deeper</a>'},
            "/p2": {"body": "<html><body>deep</body></html>"},
            "/big.js": {"body": "B" * (96 * 1024), "content_type": "application/javascript"},
        })

    def tearDown(self):
        self.site.close()

    def run_discovery(self, **policy_overrides):
        policy = make_policy(self.site, **policy_overrides)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        return service.run("example.test", [make_seed(self.site, "/")])

    def test_page_depth_and_size_limits_reported(self):
        result = self.run_discovery(page_depth=1, artifact_depth=1, max_artifact_size=1024)
        joined = " ".join(result.coverage_limits)
        self.assertIn("page depth limit reached", joined)
        self.assertIn("response(s) truncated at the size limit", joined)

    def test_artifact_depth_limit_reported(self):
        result = self.run_discovery(page_depth=1, artifact_depth=0)
        joined = " ".join(result.coverage_limits)
        self.assertIn("artifact depth limit reached", joined)

    def test_robots_disallow_reported(self):
        self.site.routes["/"]["body"] = '<a href="/hidden">hidden</a>'
        result = self.run_discovery(page_depth=1, artifact_depth=0)
        joined = " ".join(result.coverage_limits)
        self.assertIn("path(s) skipped per robots.txt", joined)

    def test_external_references_reported(self):
        self.site.routes["/"]["body"] = '<a href="https://external.example.org/x">ext</a>'
        result = self.run_discovery(page_depth=0, artifact_depth=0)
        joined = " ".join(result.coverage_limits)
        self.assertIn("external references recorded as observations only", joined)

    def test_unresolvable_seed_host_not_fetched(self):
        policy = make_policy(self.site, page_depth=0, artifact_depth=0)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: [])
        result = service.run("example.test", [make_seed(self.site, "/")])
        self.assertEqual(self.site.requested_paths(), [])
        self.assertIn("host(s) not resolvable", " ".join(result.coverage_limits))

    def test_budget_exhaustion_is_visible(self):
        result = self.run_discovery(page_depth=5, artifact_depth=0, max_requests=3)
        self.assertTrue(
            any("request limit" in item for item in result.stats["budget-limits-hit"]),
            result.stats["budget-limits-hit"],
        )

    def test_transport_errors_surface_in_errors_and_stats(self):
        result = self.run_discovery(page_depth=1, artifact_depth=0)
        self.assertEqual(result.stats["transport-errors"], 0)
        self.assertEqual(result.errors, [])


class ProgressAndSeedsTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": "<html><body>home</body></html>"},
        })

    def tearDown(self):
        self.site.close()

    def test_progress_callback_receives_updates(self):
        seen = []
        policy = make_policy(self.site, page_depth=0, artifact_depth=0)
        service = WebDiscoveryService(
            policy=policy, resolver=lambda host: ["127.0.0.1"], progress=seen.append
        )
        service.run("example.test", [make_seed(self.site, "/")])
        self.assertTrue(seen)
        self.assertTrue(all(isinstance(item, str) for item in seen))

    def test_multiple_seeds_same_origin_deduplicated(self):
        policy = make_policy(self.site, page_depth=0, artifact_depth=0)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        seeds = [
            make_seed(self.site, "/"),
            make_seed(self.site, "/?utm_campaign=x"),
            make_seed(self.site, "/#fragment"),
        ]
        service.run("example.test", seeds)
        home_hits = self.site.hits_for("/")
        self.assertEqual(len(home_hits), 1)

    def test_out_of_policy_seed_port_is_rejected(self):
        policy = make_policy(self.site, page_depth=0, artifact_depth=0)
        policy.allowed_ports = {"http": [80]}  # fixture port not allowed
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        result = service.run("example.test", [make_seed(self.site, "/")])
        self.assertEqual(self.site.requested_paths(), [])
        self.assertEqual(result.serialized_observations["excluded"].get("seed-bad-port"), 1)

    def test_empty_seed_list_returns_empty_result(self):
        policy = make_policy(self.site, page_depth=0, artifact_depth=0)
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        result = service.run("example.test", [])
        self.assertEqual(result.candidates, [])
        self.assertEqual(result.observations, [])
        self.assertEqual(result.stats["pages-processed"], 0)


if __name__ == "__main__":
    unittest.main()
