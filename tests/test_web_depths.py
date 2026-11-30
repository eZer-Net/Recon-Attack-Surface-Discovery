"""Depth matrix tests: page navigation depth and artifact depth are
independent budgets (report §7).

Fixture topology (deterministic):
    /  -> /p1 -> /p2 -> /p3 -> /p4 -> /p5   (navigation chain)
    each page /pN references /jsN.js as its script
    /js1.js carries sourceMappingURL=/js1.js.map
    the map embeds sourcesContent with host mapdeep.example.test

robots.txt is served with no Sitemap directive, so bootstrap costs exactly
one request (robots.txt) and sitemap.xml is never fetched.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery import WebDiscoveryService
from tests.web_fixture import FixtureSite, make_policy, make_seed

PAGES = ["/", "/p1", "/p2", "/p3", "/p4", "/p5"]


def build_routes() -> dict:
    routes = {
        "/robots.txt": {"body": "User-agent: *\nDisallow: /admin-private\n", "content_type": "text/plain"},
        "/admin-private/x": {"body": "<html><body>secret</body></html>"},
    }
    for index, path in enumerate(PAGES):
        next_page = PAGES[index + 1] if index + 1 < len(PAGES) else None
        number = index + 1
        parts = []
        if next_page:
            parts.append(f'<a href="{next_page}">next</a>')
        parts.append(f'<script src="/js{number}.js"></script>')
        routes[path] = {"body": f"<html><body>{''.join(parts)}</body></html>"}
        routes[f"/js{number}.js"] = {
            "body": f"var tag = 'js{number}';",
            "content_type": "application/javascript",
        }
    routes["/js1.js"] = {
        "body": "var tag = 'js1';//# sourceMappingURL=/js1.js.map",
        "content_type": "application/javascript",
    }
    routes["/js1.js.map"] = {
        "json": {
            "version": 3,
            "sources": ["../src/one.ts"],
            "sourcesContent": ["var deep = 'mapdeep.example.test';"],
            "mappings": "AAAA",
        },
        "content_type": "application/octet-stream",
    }
    return routes


class DepthMatrixTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite(build_routes())

    def tearDown(self):
        self.site.close()

    def crawl(self, page_depth, artifact_depth, **policy_overrides):
        policy = make_policy(
            self.site,
            page_depth=page_depth,
            artifact_depth=artifact_depth,
            **policy_overrides,
        )
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        return service.run("example.test", [make_seed(self.site, "/")])

    def assert_fetches(self, result, expected_paths):
        self.assertEqual(sorted(self.site.content_paths()), sorted(expected_paths))

    # ------------------------------------------------------------- matrix

    def test_0_0_seeds_only(self):
        result = self.crawl(0, 0)
        self.assert_fetches(result, ["/"])

    def test_0_1_seeds_plus_direct_artifacts(self):
        result = self.crawl(0, 1)
        # js1 is a direct artifact of the seed; its map would be depth 2.
        self.assert_fetches(result, ["/", "/js1.js"])
        self.assertNotIn("mapdeep.example.test", [c.value for c in result.candidates])

    def test_1_0_one_navigation_hop_no_artifacts(self):
        result = self.crawl(1, 0)
        self.assert_fetches(result, ["/", "/p1"])

    def test_1_1_one_hop_plus_direct_artifacts(self):
        result = self.crawl(1, 1)
        self.assert_fetches(result, ["/", "/p1", "/js1.js", "/js2.js"])
        # The map is an artifact of an artifact: depth 2 > 1, not fetched.
        self.assertNotIn("mapdeep.example.test", [c.value for c in result.candidates])

    def test_3_2_three_hops_two_dependency_levels(self):
        result = self.crawl(3, 2)
        self.assert_fetches(result, [
            "/", "/p1", "/p2", "/p3",           # page depth 3
            "/js1.js", "/js2.js", "/js3.js", "/js4.js",  # depth 1 artifacts
            "/js1.js.map",                      # depth 2 artifact
        ])
        # Embedded source content is analyzed locally: the host becomes a
        # candidate without any HTTP request to it.
        self.assertIn("mapdeep.example.test", [c.value for c in result.candidates])
        self.assertNotIn("/p4", self.site.content_paths())

    def test_page_depth_limit_records_unfetched_link(self):
        result = self.crawl(1, 0)
        values = [o.value for o in result.observations]
        self.assertIn(self.site.url("/p2"), values)  # observed, not fetched
        self.assertIn(
            "page depth limit reached: 1 link(s) recorded without fetching",
            result.coverage_limits,
        )

    def test_unlimited_pages_limited_artifacts(self):
        result = self.crawl(None, 1)
        self.assert_fetches(result, [
            "/", "/p1", "/p2", "/p3", "/p4", "/p5",
            "/js1.js", "/js2.js", "/js3.js", "/js4.js", "/js5.js", "/js6.js",
        ])

    def test_limited_pages_unlimited_artifacts(self):
        result = self.crawl(1, None)
        self.assert_fetches(result, [
            "/", "/p1",
            "/js1.js", "/js1.js.map", "/js2.js",
        ])
        self.assertIn("mapdeep.example.test", [c.value for c in result.candidates])

    def test_unlimited_unlimited_terminates_on_finite_graph(self):
        result = self.crawl(None, None)
        self.assert_fetches(result, [
            "/", "/p1", "/p2", "/p3", "/p4", "/p5",
            "/js1.js", "/js1.js.map", "/js2.js", "/js3.js", "/js4.js", "/js5.js", "/js6.js",
        ])

    def test_unlimited_unlimited_stops_on_request_budget(self):
        result = self.crawl(None, None, max_requests=5)
        # robots + seed + /p1 + /js1.js + /p2: then the budget stops further
        # requests even though depths would allow more.
        self.assertLessEqual(len(self.site.requested_paths()), 6)
        self.assertEqual(result.stats["budget"]["requests"], 5)
        self.assertTrue(
            any("request limit" in item for item in result.stats["budget-limits-hit"]),
            result.stats["budget-limits-hit"],
        )

    def test_depths_are_independent_counters(self):
        """A deep artifact chain does not advance page depth and vice versa."""
        result = self.crawl(2, 3)
        # Pages: /, /p1, /p2 (page depth 2). Artifacts: js1 (1), map (2),
        # js2 (1 of /p1), js3 (1 of /p2) — no nested maps beyond the map.
        self.assert_fetches(result, ["/", "/p1", "/p2", "/js1.js", "/js1.js.map", "/js2.js", "/js3.js"])

    def test_fetched_once_and_provenance_preserved(self):
        """A resource referenced from two pages is fetched exactly once; the
        first provenance is kept, the second is counted as a duplicate."""
        # js2 is referenced by /p1 only; reference it also from the seed page.
        self.site.routes["/"]["body"] = (
            '<a href="/p1">next</a>'
            '<script src="/js2.js"></script>'
            '<script src="/js1.js"></script>'
        )
        result = self.crawl(1, 1)
        js2_hits = self.site.hits_for("/js2.js")
        self.assertEqual(len(js2_hits), 1)
        # The observation keeps the first provenance (the seed page).
        sources = {
            o.source_url for o in result.observations
            if o.value == self.site.url("/js2.js")
        }
        self.assertEqual(sources, {self.site.url("/")})
        # The second reference from /p1 is not lost: it is counted.
        self.assertGreaterEqual(
            result.serialized_observations["excluded"].get("queue-duplicate-reference", 0), 1
        )

    def test_depth_metadata_recorded_on_observations(self):
        result = self.crawl(2, 2)
        map_observations = [
            o for o in result.observations
            if o.value == self.site.url("/js1.js.map")
        ]
        self.assertTrue(map_observations)
        self.assertEqual(map_observations[0].artifact_depth, 2)
        self.assertEqual(map_observations[0].page_depth, 0)


if __name__ == "__main__":
    unittest.main()
