"""Final functional stabilization regression tests (stage 2).

Covers the behaviors fixed by the stabilization work:
  - pipeline stage order (passive -> web -> active DNS -> merge/graph ->
    enrichment -> report) with Gobuster on and off;
  - redirect handling: every hop is an independent request with current
    URL, port, scope and referer; relative links resolve against the
    actual document address; HTTPS->HTTP downgrade is blocked;
  - cookies: per-origin isolation and standard Set-Cookie updates;
  - actual HTTP peer IP recorded, DNS/peer divergence detected;
  - JavaScript extractor completeness: IPv4/IPv6 literals, ports,
    query-bearing and relative paths, JSON-escaped URLs, hashed names;
  - HTML fallback served with a JavaScript MIME;
  - HTTP 429 with Retry-After (bounded pause, requeue, host block);
  - budgets: every actual request counts, including redirect hops;
  - provenance preservation when observations become assets;
  - dashboard import compatibility.

All network access is strictly local (127.0.0.1 fixture servers); public
addresses in fixtures are documentation-free always-failing endpoints and
never contacted.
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
from recon_attack_surface_discovery.web_discovery import WebDiscoveryResult, WebDiscoveryService
from recon_attack_surface_discovery.web_discovery.classification import ResourceKind
from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryPolicy
from recon_attack_surface_discovery.web_discovery.extractors import extract_javascript
from tests.web_fixture import (
    FixtureSite,
    StaticResolver,
    TlsFixtureSite,
    generate_self_signed_cert,
    make_seed,
    make_policy,
    TEST_DOMAIN,
)

SECOND_HOST = "portal.example.test"


def silent(func):
    def wrapper(*args, **kwargs):
        with redirect_stdout(io.StringIO()):
            return func(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# 1. Pipeline stage order
# ---------------------------------------------------------------------------


class StageOrderTests(unittest.TestCase):
    """The research sequence: passive -> web -> active DNS -> merge/graph."""

    def fake_orchestrator(self, calls, gobuster_assets):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return ["198.51.100.27"]

        class FakeOrchestrator(PipelineOrchestratorService):
            def run_theharvester_stage(self, **kwargs):
                calls.append("theharvester")
                return ({}, Path(kwargs["raw_output_base_path"]).with_suffix(".json"), [
                    {"value": "example.com", "type": "domain"},
                ], 0)

            def run_certificate_transparency_stage(self, target_domain):
                calls.append("certificate-transparency")
                return []

            def run_httpx_single(self, target, httpx_path):
                return {"records": [{"url": f"https://{target}", "status-code": 200}]}

            def run_web_discovery_stage(self, report, target_domain, run_config, output_path):
                calls.append("web-discovery")
                return None

            def run_dns_bruteforce_stage(self, target_domain, gobuster_path, wordlist):
                calls.append("dns-bruteforce")
                return gobuster_assets

            def run_cdncheck_single(self, host, cdncheck_path):
                return []

            def run_nmap_single(self, host, nmap_path, run_config):
                return [{"port": 443, "protocol": "tcp", "status": "open", "service": "HTTPS"}]

        return FakeOrchestrator(input_service=FakeInputService())

    @silent
    def test_web_discovery_runs_before_active_dns(self):
        calls = []
        gobuster_assets = [{"value": "new.example.com", "type": "subdomain", "notes": "DNS bruteforce"}]
        orchestrator = self.fake_orchestrator(calls, gobuster_assets)
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            report = orchestrator.run_pipeline(
                "example.com",
                {"theharvester": "fake", "httpx": "fake", "cdncheck": "fake", "nmap": "fake", "gobuster": "fake"},
                RunConfig(ports=[443], dns_bruteforce_profile="top1000", dns_wordlist_path="/tmp/none.txt"),
                Path(tempfile.mkdtemp()) / "report.json", Path(tempfile.mkdtemp()) / "raw", [],
            )
        self.assertLess(calls.index("web-discovery"), calls.index("dns-bruteforce"))
        # Gobuster results are merged after the run: the discovered host is
        # part of the final graph.
        self.assertTrue(any(
            entry["target"] == "new.example.com"
            for group in report["ips"]
            for entry in group.get("subdomains", [])
        ))
        self.assertEqual(report["summary"]["discovery-sources"]["dns-bruteforce"], 1)

    @silent
    def test_gobuster_disabled_skips_active_dns_stage(self):
        calls = []
        orchestrator = self.fake_orchestrator(calls, [])
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            orchestrator.run_pipeline(
                "example.com",
                {"theharvester": "fake", "httpx": "fake", "cdncheck": "fake", "nmap": "fake"},
                RunConfig(ports=[443]),
                Path(tempfile.mkdtemp()) / "report.json", Path(tempfile.mkdtemp()) / "raw", [],
            )
        self.assertNotIn("dns-bruteforce", calls)
        self.assertEqual(calls[:3], ["theharvester", "certificate-transparency", "web-discovery"])

    @silent
    def test_stage_order_with_gobuster_off_keeps_full_contract(self):
        calls = []
        orchestrator = self.fake_orchestrator(calls, [])
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            report = orchestrator.run_pipeline(
                "example.com",
                {"theharvester": "fake", "httpx": "fake", "cdncheck": "fake", "nmap": "fake"},
                RunConfig(ports=[443]),
                Path(tempfile.mkdtemp()) / "report.json", Path(tempfile.mkdtemp()) / "raw", [],
            )
            payload = orchestrator.build_recon_import_payload(report)
        self.assertEqual(set(payload), {"assets", "relations", "portBindings", "unresolvedPorts"})
        self.assertEqual(payload["unresolvedPorts"], [])
        self.assertFalse(any(asset["type"] == "url" for asset in payload["assets"]))


# ---------------------------------------------------------------------------
# 2. Redirect handling
# ---------------------------------------------------------------------------


class RedirectTests(unittest.TestCase):
    def setUp(self):
        self.site_a = FixtureSite({})
        self.site_b = FixtureSite({})

    def tearDown(self):
        self.site_a.close()
        self.site_b.close()

    def policy(self, **overrides):
        defaults = dict(
            page_depth=3,
            artifact_depth=1,
            request_pause=0.0,
            time_limit=30.0,
            allowed_ports={"http": [80, self.site_a.port, self.site_b.port], "https": [443, self.site_a.port, self.site_b.port]},
        )
        defaults.update(overrides)
        from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryPolicy
        return WebDiscoveryPolicy(**defaults)

    def run_engine(self, policy, seeds, target=TEST_DOMAIN):
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        return service.run(target, seeds)

    @silent
    def test_redirect_to_other_allowed_port_hits_target_server(self):
        """A redirect to another allowed origin/port must be served by THAT
        server (regression: the request used to be re-sent to the original
        server because port/scheme were not recomputed per hop)."""
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": f"http://{TEST_DOMAIN}:{self.site_b.port}/api/"},
        })
        self.site_b.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/api/": {"body": "<html><body>api root</body></html>"},
        })
        result = self.run_engine(self.policy(), [make_seed(self.site_a, "/")])
        self.assertEqual(self.site_b.hit_count("/api/"), 1)
        self.assertEqual(self.site_a.hit_count("/api/"), 0)
        values = {o.value for o in result.observations}
        self.assertIn(f"http://{TEST_DOMAIN}:{self.site_b.port}/api/", values)

    @silent
    def test_redirect_chain_referer_follows_previous_hop(self):
        """The referer of hop N+1 is the URL of hop N (the redirecting
        resource), sanitized by the transport rules."""
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": "/landing?session_token=secret-token-123"},
            "/landing": {"body": "<html><body>landing</body></html>"},
        })
        result = self.run_engine(self.policy(), [make_seed(self.site_a, "/")])
        landing_hits = self.site_a.hits_for("/landing")
        self.assertEqual(len(landing_hits), 1)
        # Same-origin navigation referer keeps the URL of the previous hop;
        # the transport must not leak it to a foreign origin (none here).
        self.assertTrue(landing_hits[0]["referer"].startswith(f"http://{TEST_DOMAIN}:{self.site_a.port}/"))
        reasons = {o.classification_reason for o in result.observations}
        self.assertIn("redirect-chain", reasons)
        # The sensitive query of the final URL is redacted in the report.
        values = {o.value for o in result.observations}
        self.assertTrue(any("session_token=REDACTED" in value for value in values))
        self.assertTrue(all("secret-token-123" not in value for value in values))

    @silent
    def test_relative_links_resolve_after_cross_origin_redirect(self):
        """Relative links of a redirected page resolve against the actual
        document address, not the original request URL."""
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": f"http://{TEST_DOMAIN}:{self.site_b.port}/landing"},
        })
        self.site_b.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/landing": {"body": '<html><body><a href="/next">next</a></body></html>'},
            "/next": {"body": "<html><body>next page</body></html>"},
        })
        self.run_engine(self.policy(), [make_seed(self.site_a, "/")])
        self.assertEqual(self.site_b.hit_count("/next"), 1)
        self.assertEqual(self.site_a.hit_count("/next"), 0)

    @silent
    def test_cross_host_redirect_within_scope_uses_target_host(self):
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": f"http://{SECOND_HOST}:{self.site_a.port}/console"},
            "/console": {"body": "<html><body>console</body></html>"},
        })
        seeds = [
            make_seed(self.site_a, "/"),
            make_seed(self.site_a, "/console", host=SECOND_HOST),  # marks the host as an explicit permission
        ]
        self.run_engine(self.policy(), seeds)
        console_hits = self.site_a.hits_for("/console")
        # The host was reachable both as an explicit seed and as a redirect
        # target; every request is served under the target host header.
        # Non-default HTTP ports are part of the origin: the Host header
        # carries host:port so virtual-host routing on custom ports works.
        self.assertTrue(console_hits)
        self.assertTrue(all(hit["host"] == f"{SECOND_HOST}:{self.site_a.port}" for hit in console_hits))

    @silent
    def test_external_redirect_recorded_not_followed(self):
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": "http://outside.example.org/away"},
        })
        result = self.run_engine(self.policy(), [make_seed(self.site_a, "/")])
        values = {(o.value, o.classification_reason) for o in result.observations}
        self.assertTrue(any(
            reason == "external-redirect-target" and "outside.example.org" in value
            for value, reason in values
        ))

    @silent
    def test_https_to_http_downgrade_blocked(self):
        certs = generate_self_signed_cert(Path(tempfile.mkdtemp()))
        if not certs:
            self.skipTest("openssl CLI unavailable")
        with TlsFixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": f"http://{TEST_DOMAIN}:{self.site_a.port}/plain"},
            "/plain": {"body": "<html><body>plaintext</body></html>"},
        }, certs["cert"], certs["key"]) as tls_site:
            from recon_attack_surface_discovery.web_discovery.contracts import Seed
            policy = self.policy(ca_bundle=str(certs["cert"]), allowed_ports={
                "http": [80, self.site_a.port, tls_site.port],
                "https": [443, tls_site.port],
            })
            https_seed = Seed(
                url=tls_site.url("/", host=TEST_DOMAIN, scheme="https"),
                host=TEST_DOMAIN, source_type="test",
            )
            self.run_engine(policy, [https_seed])
            # The plaintext target was never contacted.
            self.assertEqual(self.site_a.hit_count("/plain"), 0)
            self.assertEqual(tls_site.hit_count("/plain"), 0)

    @silent
    def test_https_peer_divergence_is_prevented_by_pinning(self):
        """The engine dials ONLY the verified DNS answer.

        When the verified answer (8.8.8.4) differs from where the fixture
        actually lives (127.0.0.1), the pinned connection goes to the
        verified address — nothing reaches the fixture and no invented
        peer observation is recorded (pre-fix the engine connected by
        name, reached an unverified peer and then recorded the
        divergence after the response)."""
        certs = generate_self_signed_cert(Path(tempfile.mkdtemp()))
        if not certs:
            self.skipTest("openssl CLI unavailable")
        with TlsFixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": "<html><body>ok</body></html>"},
        }, certs["cert"], certs["key"]) as tls_site:
            from recon_attack_surface_discovery.web_discovery.contracts import Seed
            policy = WebDiscoveryPolicy(
                page_depth=1,
                artifact_depth=0,
                request_pause=0.0,
                time_limit=30.0,
                connect_timeout=1.0,
                read_timeout=2.0,
                user_agent="tls-tests/1.0",
                ca_bundle=str(certs["cert"]),
                allowed_ports={"http": [80], "https": [443, tls_site.port]},
            )
            resolver = StaticResolver(answers={TEST_DOMAIN: ["8.8.8.4"]})
            service = WebDiscoveryService(policy=policy, resolver=resolver)
            https_seed = Seed(
                url=tls_site.url("/", host=TEST_DOMAIN, scheme="https"),
                host=TEST_DOMAIN, source_type="test",
            )
            result = service.run(TEST_DOMAIN, [https_seed])
            # Nothing reached the fixture: the connection went to the
            # verified address, which is not the fixture.
            self.assertEqual(tls_site.hit_count("/"), 0)
            self.assertEqual(tls_site.hit_count("/robots.txt"), 0)
            observed = {o.value for o in result.observed_ips}
            self.assertNotIn("127.0.0.1", observed)
            # The refusal is honest: a transport-level failure, not silence.
            self.assertGreaterEqual(result.stats.get("transport-errors", 0), 1)

    @silent
    def test_http_peer_ip_matches_verified_dns(self):
        self.site_a.routes.update({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": "<html><body>ok</body></html>"},
        })
        result = self.run_engine(self.policy(), [make_seed(self.site_a, "/")])
        values = {(o.value, o.classification_reason) for o in result.observed_ips}
        self.assertIn(("127.0.0.1", "ip-observed-during-http"), values)


# ---------------------------------------------------------------------------
# 3. Cookies
# ---------------------------------------------------------------------------


class CookieTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"set_cookie": "sid=first-session; Path=/", "body": '<html><body><a href="/welcome">w</a></body></html>'},
            "/welcome": {"body": "<html><body>welcome</body></html>"},
        })

    def tearDown(self):
        self.site.close()

    def run_engine(self, policy, seeds):
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        return service.run(TEST_DOMAIN, seeds)

    @silent
    def test_set_cookie_is_sent_on_subsequent_request(self):
        policy = make_policy(self.site, page_depth=2, artifact_depth=0)
        self.run_engine(policy, [make_seed(self.site, "/")])
        welcome_hits = self.site.hits_for("/welcome")
        self.assertEqual(len(welcome_hits), 1)
        self.assertIn("sid=first-session", welcome_hits[0]["cookie"] or "")

    @silent
    def test_cookies_never_reach_the_report(self):
        policy = make_policy(self.site, page_depth=2, artifact_depth=0)
        result = self.run_engine(policy, [make_seed(self.site, "/")])
        serialized = json.dumps(result.serialized_observations)
        self.assertNotIn("first-session", serialized)
        self.assertNotIn("sid=", serialized)

    @silent
    def test_cookie_jars_are_isolated_per_origin(self):
        second = "other.example.test"
        policy = make_policy(self.site, page_depth=2, artifact_depth=0)
        policy.allowed_ports = {"http": [80, self.site.port], "https": [443, self.site.port]}
        seeds = [
            make_seed(self.site, "/", host=TEST_DOMAIN),
            make_seed(self.site, "/other-root", host=second),
        ]
        self.site.routes["/other-root"] = {"body": '<html><body><a href="/other-page">p</a></body></html>'}
        self.site.routes["/other-page"] = {"body": "<html><body>page</body></html>"}
        service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
        service.run(TEST_DOMAIN, seeds)
        other_hits = self.site.hits_for("/other-page")
        self.assertEqual(len(other_hits), 1)
        # The second origin never receives the first origin's cookie.
        self.assertNotIn("sid=first-session", other_hits[0]["cookie"] or "")


# ---------------------------------------------------------------------------
# 4. HTTP 429 and Retry-After
# ---------------------------------------------------------------------------


class RateLimitTests(unittest.TestCase):
    def run_engine(self, routes, **policy_overrides):
        site = FixtureSite(routes)
        try:
            policy = make_policy(site, page_depth=2, artifact_depth=0, rate_limit_max_wait=0.01, **policy_overrides)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            return site, service.run(TEST_DOMAIN, [make_seed(site, "/")])
        finally:
            site.close()

    @silent
    def test_first_429_pauses_and_requeues(self):
        site, result = self.run_engine({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"responses": [{"status": 429, "retry_after": "0"}, {"status": 200, "body": "<html><body>ok</body></html>"}]},
        })
        self.assertEqual(site.hit_count("/"), 2)
        self.assertGreaterEqual(result.stats.get("pages-processed", 0), 1)
        self.assertIn("rate-limited-pause", result.serialized_observations["excluded"])

    @silent
    def test_repeated_429_blocks_host_without_losing_the_url(self):
        _, result = self.run_engine({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"responses": [{"status": 429, "retry_after": "0"}, {"status": 429, "retry_after": "0"}]},
        })
        self.assertIn("rate-limited-host-blocked", result.serialized_observations["excluded"])
        reasons = {(o.classification_reason, o.validation_status) for o in result.observations}
        self.assertIn(("rate-limited-host-blocked", "http-429"), reasons)

    @silent
    def test_retry_after_http_date_is_parsed(self):
        from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine
        self.assertEqual(NavigationEngine._parse_retry_after("0"), 0.0)
        self.assertEqual(NavigationEngine._parse_retry_after("7"), 7.0)
        self.assertIsNone(NavigationEngine._parse_retry_after("soon"))
        parsed = NavigationEngine._parse_retry_after("Wed, 21 Oct 2099 07:28:00 GMT")
        self.assertIsNotNone(parsed)
        self.assertGreater(parsed, 0.0)


# ---------------------------------------------------------------------------
# 5. Budgets count every actual request
# ---------------------------------------------------------------------------


class BudgetTests(unittest.TestCase):
    @silent
    def test_redirect_hops_count_against_the_request_budget(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"status": 302, "location": "/mid"},
            "/mid": {"status": 302, "location": "/final"},
            "/final": {"body": '<html><body><a href="/away">away</a></body></html>'},
            "/away": {"body": "<html><body>never fetched</body></html>"},
        })
        try:
            policy = make_policy(site, page_depth=5, artifact_depth=0, max_requests=3)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            # Exactly three actual requests: seed + two redirect hops. The
            # budget stops before /away.
            self.assertEqual(result.stats["requests"], 3)
            self.assertEqual(site.hit_count("/away"), 0)
            self.assertTrue(any("request limit" in item for item in result.stats["budget-limits-hit"]))
        finally:
            site.close()

    @silent
    def test_observations_beyond_depth_are_kept_without_requests(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<html><body><a href="/p1">p1</a></body></html>'},
            "/p1": {"body": '<html><body><a href="/p2">p2</a></body></html>'},
            "/p2": {"body": "<html><body>deep</body></html>"},
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=0)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            self.assertEqual(site.hit_count("/p2"), 0)
            values = {(o.value, o.classification_reason) for o in result.observations}
            self.assertTrue(any(
                value.endswith("/p2") and reason == "page-depth-limit"
                for value, reason in values
            ))
        finally:
            site.close()


# ---------------------------------------------------------------------------
# 6. JavaScript extractor completeness
# ---------------------------------------------------------------------------


class JavascriptExtractorTests(unittest.TestCase):
    def test_quoted_ipv4_literals_are_preserved(self):
        text = 'var cfg = { host: "10.0.0.14", gateway: "10.0.0.1:8443", loop: "127.0.0.1" };'
        extracted = extract_javascript(text, "https://app.example.test/assets/app.js")
        addresses = {entry["address"]: entry for entry in extracted["ips"]}
        self.assertIn("10.0.0.14", addresses)
        self.assertIn("10.0.0.1", addresses)
        self.assertEqual(addresses["10.0.0.1"]["port"], 8443)
        # The port declaration is preserved on the IP record itself (IP
        # literals never enter the generic URL list: they are not targets).
        self.assertEqual(addresses["10.0.0.1"]["url"], "https://10.0.0.1:8443/")
        # Technical noise is not reported as a finding.
        self.assertNotIn("127.0.0.1", addresses)

    def test_quoted_ipv6_literals_are_preserved(self):
        text = 'var endpoints = ["[2001:db8::1]", "[2001:db8::2]:9090"];'
        extracted = extract_javascript(text, "https://app.example.test/assets/app.js")
        addresses = {entry["address"]: entry for entry in extracted["ips"]}
        self.assertIn("2001:db8::1", addresses)
        self.assertIn("2001:db8::2", addresses)
        self.assertEqual(addresses["2001:db8::2"]["port"], 9090)
        self.assertEqual(addresses["2001:db8::2"]["url"], "https://[2001:db8::2]:9090/")

    def test_quoted_host_with_port_keeps_the_port(self):
        text = 'var api = "api.example.test:8443";'
        extracted = extract_javascript(text, "https://app.example.test/app.js")
        self.assertIn("api.example.test", extracted["hosts"])
        self.assertIn("https://api.example.test:8443/", extracted["urls"])

    def test_json_escaped_urls_are_unfolded(self):
        text = r'var cfg = "https:\/\/api.example.test\/v2\/health";'
        extracted = extract_javascript(text, "https://app.example.test/app.js")
        self.assertIn("https://api.example.test/v2/health", extracted["urls"])

    def test_paths_with_queries_and_templates_are_kept(self):
        text = 'var endpoints = ["/api/v2?limit=10", "/users/{id}", "/files/a+b.bin"];'
        extracted = extract_javascript(text, "https://app.example.test/app.js")
        for path in ("/api/v2?limit=10", "/users/{id}", "/files/a+b.bin"):
            self.assertIn(path, extracted["paths"])

    def test_relative_references_resolve_against_the_document(self):
        text = 'import("./chunks/loader.js"); const s = "../shared/consts.js";'
        source = "https://app.example.test/assets/app.js"
        extracted = extract_javascript(text, source)
        self.assertIn("https://app.example.test/assets/chunks/loader.js", extracted["urls"])
        self.assertIn("https://app.example.test/shared/consts.js", extracted["urls"])

    def test_hashed_asset_names_are_not_lost(self):
        text = 'var bundle = "/assets/app.a1b2c3d4e5f6.js";'
        extracted = extract_javascript(text, "https://app.example.test/app.js")
        self.assertIn("/assets/app.a1b2c3d4e5f6.js", extracted["paths"])
        # A hashed file name never becomes a hostname candidate.
        self.assertNotIn("app.a1b2c3d4e5f6.js", extracted["hosts"])


# ---------------------------------------------------------------------------
# 7. HTML fallback with a JavaScript MIME
# ---------------------------------------------------------------------------


class HtmlFallbackTests(unittest.TestCase):
    @silent
    def test_js_mime_html_fallback_is_classified_and_harvested(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<html><body><script src="/app.js"></script></body></html>'},
            "/app.js": {
                "body": '<!doctype html><html><head><script>var cfg = "cfg.example.test";</script></head></html>',
                "content_type": "text/javascript; charset=utf-8",
            },
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=1)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            # The fallback body was recognized as HTML and harvested: the
            # inline script host became a candidate.
            self.assertIn("cfg.example.test", [c.value for c in result.candidates])
            reasons = {(o.classification_reason) for o in result.observations}
            self.assertIn("html-fallback-for-artifact", reasons)
            # No queue expansion happened: only the seed page and the artifact.
            self.assertEqual(sorted(site.content_paths()), ["/", "/app.js"])
        finally:
            site.close()

    def test_plain_media_html_sniff_wins_over_script_kind(self):
        from recon_attack_surface_discovery.web_discovery.classification import decide_resource_kind
        html_body = b"<!doctype html><html><body>fallback</body></html>"
        self.assertEqual(decide_resource_kind("/app.js", "text/javascript", html_body), ResourceKind.PAGE)
        self.assertEqual(decide_resource_kind("/cfg.json", "application/json", html_body), ResourceKind.PAGE)
        # A real JS body keeps its kind; XML keeps its prolog behavior.
        self.assertEqual(decide_resource_kind("/app.js", "text/javascript", b"var x = 1;"), ResourceKind.SCRIPT)
        self.assertEqual(decide_resource_kind("/feed.xml", "application/xml", b'<?xml version="1.0"?><rss/>'), ResourceKind.XML)


# ---------------------------------------------------------------------------
# 8. Content IPs and third-party exclusion
# ---------------------------------------------------------------------------


class ContentIpTests(unittest.TestCase):
    @silent
    def test_content_ip_stays_a_diagnostic_observation(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<html><body><script>var upstream = "203.0.113.55:8443";</script></body></html>'},
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=0)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            self.assertEqual(result.candidates, [])
            ip_observations = [o for o in result.observations if o.classification_reason == "ip-in-content"]
            self.assertEqual(len(ip_observations), 1)
            self.assertEqual(ip_observations[0].value, "203.0.113.55")
            # The port declaration is preserved as an observation.
            self.assertTrue(any("203.0.113.55:8443" in o.value for o in result.observations))
        finally:
            site.close()

    @silent
    def test_candidate_standardization_never_auto_targets_content_ips(self):
        orchestrator = PipelineOrchestratorService()
        report = {
            "ips": [{"ip": "198.51.100.7", "input-ip-assets": [], "domains": [], "subdomains": []}],
            "web-observations": {"observations": []},
        }
        from recon_attack_surface_discovery.web_discovery.contracts import Observation as WebObservation
        web_result = WebDiscoveryResult(candidates=[], observations=[], observed_ips=[])
        web_result.observed_ips.append(WebObservation(
            value="203.0.113.55", kind="ip-address", source_url=None,
            source_type="web-discovery", discovery_method="js-content",
            page_depth=0, artifact_depth=0, scope_status="external",
            validation_status="observed-not-verified", classification_reason="ip-in-content",
        ))
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            stats = orchestrator.run_web_candidate_standardization_stage(
                report, web_result, RunConfig(ports=[80]), Path("/tmp/x.json"), "fake-httpx"
            )
        self.assertEqual(stats["accepted"], 0)
        self.assertFalse(any(g["ip"] == "203.0.113.55" for g in report["ips"]))
        observed = report["web-observations"]["observed-ips"]
        self.assertEqual(observed[0]["provenance"], "in-content")


# ---------------------------------------------------------------------------
# 9. Provenance preservation
# ---------------------------------------------------------------------------


class ProvenanceTests(unittest.TestCase):
    @silent
    def test_provenance_is_preserved_when_observations_become_assets(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return ["198.51.100.27"]

        orchestrator = PipelineOrchestratorService(input_service=FakeInputService())
        from recon_attack_surface_discovery.web_discovery.contracts import AssetCandidate
        web_result = WebDiscoveryResult(candidates=[], observations=[], observed_ips=[])
        web_result.candidates.append(AssetCandidate(
            value="api.example.com", kind="subdomain", source_type="web-discovery",
            source_url="http://example.com/?token=abc123", discovery_method="inline-script",
            page_depth=0, artifact_depth=1,
        ))
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]), \
             patch.object(orchestrator, "run_httpx_single", return_value={"records": [{"url": "https://api.example.com", "status-code": 200}]}):
            stats = orchestrator.run_web_candidate_standardization_stage(
                report := {
                    "ips": [{"ip": "198.51.100.27", "input-ip-assets": [], "domains": [], "subdomains": []}],
                    "web-observations": {},
                },
                web_result, RunConfig(ports=[80]), Path("/tmp/x.json"), "fake-httpx"
            )
        self.assertEqual(stats["accepted"], 1)
        rows = report["asset-provenance"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        # Where: source URL (sensitive values redacted); how: detected-by;
        # method; confirmation status after DNS.
        self.assertEqual(row["source-url"], "http://example.com/?token=REDACTED")
        self.assertEqual(row["detected-by"], "web-discovery")
        self.assertEqual(row["detection-method"], "inline-script")
        self.assertEqual(row["confirmation-status"], "dns-resolved")
        self.assertEqual(row["page-depth"], 0)
        self.assertEqual(row["artifact-depth"], 1)
        entry = next(e for g in report["ips"] for e in g["subdomains"] if e["target"] == "api.example.com")
        self.assertIn("via inline-script", entry["notes"])
        self.assertIn("source: http://example.com/?token=REDACTED", entry["notes"])
        self.assertIn("depths p0/a1", entry["notes"])

    @silent
    def test_repeated_discovery_keeps_independent_sources(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                return ["198.51.100.27"]

        orchestrator = PipelineOrchestratorService(input_service=FakeInputService())
        from recon_attack_surface_discovery.web_discovery.contracts import AssetCandidate
        report = {
            "ips": [{
                "ip": "198.51.100.27", "input-ip-assets": [], "domains": [],
                "subdomains": [{"target": "api.example.com", "notes": "web-discovery; via inline-script"}],
            }],
            "web-observations": {},
        }
        web_result = WebDiscoveryResult(candidates=[], observations=[], observed_ips=[])
        web_result.candidates.append(AssetCandidate(
            value="api.example.com", kind="subdomain", source_type="web-discovery",
            source_url="http://example.com/js/config.js", discovery_method="js-content",
            page_depth=1, artifact_depth=1,
        ))
        with patch.object(orchestrator, "get_wildcard_dns_ips", return_value=[]):
            stats = orchestrator.run_web_candidate_standardization_stage(
                report, web_result, RunConfig(ports=[80]), Path("/tmp/x.json"), "fake-httpx"
            )
        self.assertEqual(stats["already-known"], 1)
        entry = report["ips"][0]["subdomains"][0]
        self.assertIn("via inline-script", entry["notes"])
        self.assertIn("also via js-content", entry["notes"])
        rows = report["asset-provenance"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["confirmation-status"], "already-confirmed")


# ---------------------------------------------------------------------------
# 10. Status filter and export semantics
# ---------------------------------------------------------------------------


class ExportSemanticsTests(unittest.TestCase):
    @silent
    def test_unresolved_instrument_failure_keeps_the_asset(self):
        """An httpx task crash never deletes a discovered host: the group
        keeps the entry with the error record and the export keeps it too."""
        orchestrator = PipelineOrchestratorService()
        report = {"ips": [{
            "ip": "198.51.100.27", "input-ip-assets": [], "domains": [], "subdomains": [
                {"target": "api.example.com", "result-httpx": [{"status": "error", "reason": "httpx-task-crashed"}]},
            ],
        }]}
        orchestrator.apply_httpx_single_result(
            report, "api.example.com", None,
        )
        entry = report["ips"][0]["subdomains"][0]
        self.assertEqual(entry["result-httpx"][0]["reason"], "httpx-task-crashed")
        # No status filter configured -> the asset is exported.
        payload = orchestrator.build_recon_import_payload(report)
        self.assertIn("api.example.com", [asset["value"] for asset in payload["assets"]])


# ---------------------------------------------------------------------------
# 11. Stage-2/3 session: budget continuation
# ---------------------------------------------------------------------------


class WebSessionTests(unittest.TestCase):
    @silent
    def test_supplement_pass_reuses_session_budget_and_ledger(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": '<html><body><a href="/second">go</a></body></html>'},
            "/second": {"body": '<html><body><script>var h = "sup.example.test";</script></body></html>'},
            "/other": {"body": '<html><body>other page</body></html>'},
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=1, max_requests=12)
            service = WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])
            session = service.open(TEST_DOMAIN, [make_seed(site, "/")])
            try:
                first = session.run([make_seed(site, "/")])
                # Pass 1 crawls the seed page and finds the new host.
                hosts = {c.value for c in first.candidates}
                self.assertIn("sup.example.test", hosts)
                requests_after_first = session.budget.requests_total
                second = session.run([make_seed(site, "/other")])
                # The budget continues across passes; no reset to zero.
                self.assertGreater(session.budget.requests_total, requests_after_first)
                self.assertGreaterEqual(second.stats["requests"], 1)
                # Pass-1 observed state is not lost in pass-2 results.
                self.assertTrue(second.observed_ips)
                # Cookie jars survive between passes but never reach the report.
                serialized = json.dumps(second.serialized_observations)
                self.assertNotIn("Cookie", serialized)
            finally:
                session.close()
        finally:
            site.close()


if __name__ == "__main__":
    unittest.main()
