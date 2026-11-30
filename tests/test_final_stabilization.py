"""Final stabilization regression tests (stage 3).

One regression test per confirmed defect, fixed right before the
architectural decomposition:

  - transport: the actual socket peer is verified against the scope
    decision BEFORE any request byte is sent; a mismatch aborts the
    request and nothing reaches the network;
  - transport: the real peer is recorded even when the connection fails
    mid-read (no response status), and a missing peer is never
    substituted by the pre-connect DNS answer;
  - transport: transparent internal retries (stale pooled socket) are
    charged to the budget like any other wire request;
  - scope: verified DNS answers expire after a TTL and are cached per
    (host, trusted) pair;
  - rate limiting: a Retry-After longer than the policy cap blocks the
    origin instead of re-sending before the demanded deadline;
  - observations: URL paths stay case-sensitive in dedup identity;
  - orchestrator: HTTPX targets and DNS candidates outside the target
    scope are refused as an admission decision (recorded, not silently
    probed);
  - orchestrator: the web-discovery supplement pass after Active DNS
    Discovery is no longer lost when stage 2 had no seeds;
  - orchestrator: asset existence and HTTP service availability are
    separate diagnostic facts;
  - web discovery: explicitly declared resource dependencies (page ->
    script -> sourcemap) are honored within the artifact depth.

All network access is strictly local (127.0.0.1 fixture servers); public
addresses in fixtures are never contacted.
"""
import io
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.orchestrator_service import (  # noqa: E402
    PipelineOrchestratorService,
)
from recon_attack_surface_discovery.services.input_service import InputService  # noqa: E402
from recon_attack_surface_discovery.shared import RunConfig  # noqa: E402
from recon_attack_surface_discovery.web_discovery import WebDiscoveryResult  # noqa: E402
from recon_attack_surface_discovery.web_discovery.budget import Budget  # noqa: E402
from recon_attack_surface_discovery.web_discovery.contracts import (  # noqa: E402
    FetchRequest,
    FetchResponse,
    Seed,
    WebDiscoveryPolicy,
)
from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine  # noqa: E402
from recon_attack_surface_discovery.web_discovery.normalization import dedup_identity  # noqa: E402
from recon_attack_surface_discovery.web_discovery.observations import ObservationLedger  # noqa: E402
from recon_attack_surface_discovery.web_discovery.scope import ScopeGuard  # noqa: E402
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport  # noqa: E402
from tests.web_fixture import (  # noqa: E402
    FixtureSite,
    StaticResolver,
    make_seed,
    make_policy,
    TEST_DOMAIN,
)


def silent(func):
    def wrapper(*args, **kwargs):
        with redirect_stdout(io.StringIO()):
            return func(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# 1. Transport: peer verification before the request is sent
# ---------------------------------------------------------------------------


class PeerVerificationTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"body": "<html><body>home</body></html>"},
            "/hang": {"hang": 2.0},
        })

    def tearDown(self):
        self.site.close()

    def client(self, **overrides) -> HttpTransport:
        policy = WebDiscoveryPolicy(
            request_pause=0.0,
            time_limit=30.0,
            user_agent="final-stabilization-tests/1.0",
            allowed_ports={"http": [80, self.site.port]},
            **overrides,
        )
        return HttpTransport(policy)

    @staticmethod
    def fetch_request(url: str, port: int, expected: tuple) -> FetchRequest:
        return FetchRequest(
            url=url,
            purpose="navigation",
            resource_kind="page",
            connect_host="127.0.0.1",
            port=port,
            host_header=f"{TEST_DOMAIN}:{port}",
            expected_addresses=expected,
        )

    def test_peer_mismatch_aborts_before_any_request_byte(self):
        """The verified answer says 8.8.8.4, the socket peer is the fixture
        (127.0.0.1): the transport refuses to speak HTTP with an
        unverified peer — the server records zero hits."""
        client = self.client(connect_timeout=1.0)
        try:
            response = client.fetch(self.fetch_request(
                self.site.url("/"), self.site.port, expected=("8.8.8.4",),
            ))
        finally:
            client.close()
        self.assertIsNone(response.status)
        self.assertEqual(response.stop_reason, "peer-mismatch")
        self.assertEqual(self.site.hit_count("/"), 0)

    def test_matching_peer_reaches_the_server(self):
        client = self.client()
        try:
            response = client.fetch(self.fetch_request(
                self.site.url("/"), self.site.port, expected=("127.0.0.1",),
            ))
        finally:
            client.close()
        self.assertEqual(response.status, 200)

    def test_failed_read_keeps_the_real_peer(self):
        """A connection that dies mid-read still yields its peer: the fact
        'we were connected to 127.0.0.1' is recorded even without a
        response status (pre-fix the peer was only captured after a
        parseable response)."""
        client = self.client(read_timeout=0.4, connect_timeout=2.0)
        try:
            response = client.fetch(self.fetch_request(
                self.site.url("/hang"), self.site.port, expected=("127.0.0.1",),
            ))
        finally:
            client.close()
        self.assertIsNone(response.status)
        self.assertEqual(response.peer_address, "127.0.0.1")

    def test_wire_requests_count_every_send(self):
        client = self.client()
        try:
            client.fetch(self.fetch_request(self.site.url("/"), self.site.port, expected=("127.0.0.1",)))
            client.fetch(self.fetch_request(self.site.url("/"), self.site.port, expected=("127.0.0.1",)))
        finally:
            client.close()
        self.assertEqual(client.wire_requests, 2)


# ---------------------------------------------------------------------------
# 2. Navigation engine: honest peer accounting and budgeted retries
# ---------------------------------------------------------------------------


class StubTransport:
    """Duck-typed transport for engine-level accounting tests."""

    def __init__(self, response_factory=None, wire_per_fetch: int = 1):
        self.wire_requests = 0
        self.requests: List[FetchRequest] = []
        self._response_factory = response_factory
        self._wire_per_fetch = wire_per_fetch

    def fetch(self, request: FetchRequest) -> FetchResponse:
        self.requests.append(request)
        self.wire_requests += self._wire_per_fetch
        assert self._response_factory is not None
        return self._response_factory(request)

    def close_pool(self) -> None:
        pass

    def close(self) -> None:
        pass


def html_response(request: FetchRequest, peer: Optional[str]) -> FetchResponse:
    return FetchResponse(
        request_url=request.url,
        response_url=request.url,
        method="GET",
        status=200,
        http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")],
        content_type="text/html; charset=utf-8",
        media_type="text/html",
        body=b"<html><body>ok</body></html>",
        text="<html><body>ok</body></html>",
        complete=True,
        decoded_size=28,
        peer_address=peer,
    )


class NavigationPeerAccountingTests(unittest.TestCase):
    def engine(self, transport: StubTransport) -> NavigationEngine:
        policy = WebDiscoveryPolicy(
            page_depth=1,
            artifact_depth=0,
            request_pause=0.0,
            time_limit=30.0,
            allowed_ports={"http": [80, 9]},
        )
        scope = ScopeGuard(TEST_DOMAIN, resolver=StaticResolver(answers={TEST_DOMAIN: ["127.0.0.1"]}), allowed_ports=policy.allowed_ports)
        ledger = ObservationLedger(policy.max_records)
        return NavigationEngine(
            policy=policy,
            scope=scope,
            transport=transport,
            ledger=ledger,
            budget=Budget(policy),
            seed_hosts={TEST_DOMAIN},
        )

    def test_missing_peer_is_never_substituted_by_dns_answer(self):
        """Pre-fix the engine recorded `response.peer_address or
        connect_host` — a DNS answer posed as an observed connection."""
        transport = StubTransport(response_factory=lambda request: html_response(request, peer=None))
        engine = self.engine(transport)
        with redirect_stdout(io.StringIO()):
            engine.run([Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN)])
        self.assertEqual(engine.observed_ips, {})
        # The request carried the verified scope decision.
        self.assertEqual(transport.requests[0].connect_host, "127.0.0.1")
        self.assertEqual(transport.requests[0].expected_addresses, ("127.0.0.1",))

    def test_real_peer_is_recorded_even_without_a_response(self):
        transport = StubTransport(response_factory=lambda request: FetchResponse(
            request_url=request.url,
            response_url=request.url,
            method="GET",
            status=None,
            http_version=None,
            complete=False,
            stop_reason="transport-error",
            error="TimeoutError: timed out",
            peer_address="127.0.0.1",
        ))
        engine = self.engine(transport)
        with redirect_stdout(io.StringIO()):
            engine.run([Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN)])
        self.assertIn("127.0.0.1", engine.observed_ips)

    def test_internal_wire_retry_is_charged_to_the_budget(self):
        """A stale-socket resend is a real wire request: the budget, the
        stats and the exclusion ledger must all account for it. The run
        makes two fetches (robots bootstrap + seed page), each with one
        transparent resend."""
        transport = StubTransport(response_factory=lambda request: html_response(request, peer=None), wire_per_fetch=2)
        engine = self.engine(transport)
        with redirect_stdout(io.StringIO()):
            engine.run([Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN)])
        self.assertEqual(engine.budget.requests_total, 4)
        self.assertEqual(engine.stats["requests"], 4)
        self.assertEqual(engine.ledger.excluded.get("transport-retry"), 2)


class EngineFixtureTests(unittest.TestCase):
    """Engine behavior against the local fixture (real transport)."""

    def test_read_timeout_connection_records_real_peer(self):
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"hang": 2.0},
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=0, read_timeout=0.4, connect_timeout=2.0)
            service = WebDiscoveryServiceFactory().build(policy)
            with redirect_stdout(io.StringIO()):
                result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            values = {observation.value for observation in result.observed_ips}
            self.assertIn("127.0.0.1", values)
        finally:
            site.close()

    def test_retry_after_longer_than_cap_blocks_instead_of_early_resend(self):
        """Pre-fix the engine slept at most rate_limit_max_wait and re-sent
        the request long before the server's deadline."""
        site = FixtureSite({
            "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
            "/": {"responses": [{"status": 429, "retry_after": "3600"}]},
        })
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=0, rate_limit_max_wait=0.01)
            service = WebDiscoveryServiceFactory().build(policy)
            with redirect_stdout(io.StringIO()):
                result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            self.assertEqual(site.hit_count("/"), 1)
            reasons = {observation.classification_reason for observation in result.observations}
            self.assertIn("retry-after-exceeds-policy-limit", reasons)
            excluded = result.serialized_observations.get("excluded", {})
            self.assertGreaterEqual(excluded.get("rate-limited-host-blocked", 0), 1)
        finally:
            site.close()


class WebDiscoveryServiceFactory:
    """Builds the real service with a resolver pinned to the fixture."""

    @staticmethod
    def build(policy: WebDiscoveryPolicy):
        from recon_attack_surface_discovery.web_discovery import WebDiscoveryService

        return WebDiscoveryService(policy=policy, resolver=lambda host: ["127.0.0.1"])


# ---------------------------------------------------------------------------
# 3. Scope: DNS answer TTL and trusted/untrusted cache separation
# ---------------------------------------------------------------------------


class DnsCacheTtlTests(unittest.TestCase):
    def resolver(self) -> StaticResolver:
        return StaticResolver(answers={TEST_DOMAIN: ["127.0.0.1"]})

    def test_verified_answers_expire_after_ttl(self):
        resolver = self.resolver()
        guard = ScopeGuard(TEST_DOMAIN, resolver=resolver, dns_cache_ttl=0.05)
        guard.verify_host(TEST_DOMAIN)
        guard.verify_host(TEST_DOMAIN)
        # Double-resolve happened once; the second verification was cached.
        self.assertEqual(len(resolver.calls), 2)
        time.sleep(0.07)
        guard.verify_host(TEST_DOMAIN)
        # After the TTL the host is re-verified (double-resolve again).
        self.assertEqual(len(resolver.calls), 4)

    def test_trusted_and_untrusted_answers_are_cached_separately(self):
        resolver = self.resolver()
        guard = ScopeGuard(TEST_DOMAIN, resolver=resolver, dns_cache_ttl=60.0)
        trusted = guard.verify_host(TEST_DOMAIN, trusted=True)
        untrusted = guard.verify_host(TEST_DOMAIN, trusted=False)
        self.assertTrue(trusted.ok)
        self.assertFalse(untrusted.ok)
        self.assertEqual(untrusted.reason, "restricted-address")
        self.assertEqual(len(resolver.calls), 4)
        # Cached entries are not cross-contaminated.
        self.assertTrue(guard.verify_host(TEST_DOMAIN, trusted=True).ok)
        self.assertFalse(guard.verify_host(TEST_DOMAIN, trusted=False).ok)
        self.assertEqual(len(resolver.calls), 4)

    def test_non_positive_ttl_disables_caching(self):
        resolver = self.resolver()
        guard = ScopeGuard(TEST_DOMAIN, resolver=resolver, dns_cache_ttl=0.0)
        guard.verify_host(TEST_DOMAIN)
        guard.verify_host(TEST_DOMAIN)
        self.assertEqual(len(resolver.calls), 4)


# ---------------------------------------------------------------------------
# 4. Observation identity: URL paths stay case-sensitive
# ---------------------------------------------------------------------------


class ObservationIdentityTests(unittest.TestCase):
    @staticmethod
    def observation(value: str) -> Any:
        from recon_attack_surface_discovery.web_discovery.contracts import Observation

        return Observation(
            value=value,
            kind="navigation-url",
            source_url=None,
            source_type="web-discovery",
            discovery_method="test",
            page_depth=0,
            artifact_depth=0,
            scope_status="in-scope",
            validation_status="observed",
            classification_reason="test",
        )

    def test_url_paths_keep_case_in_dedup(self):
        ledger = ObservationLedger()
        self.assertTrue(ledger.add(self.observation("http://example.test:81/Admin")))
        # /admin is a different resource: both are kept.
        self.assertTrue(ledger.add(self.observation("http://example.test:81/admin")))
        # Identical value: deduplicated.
        self.assertFalse(ledger.add(self.observation("http://example.test:81/Admin")))
        # Scheme/host case never matters.
        self.assertFalse(ledger.add(self.observation("HTTP://EXAMPLE.TEST:81/Admin")))

    def test_dedup_identity_normalizes_scheme_and_host_only(self):
        self.assertEqual(dedup_identity("HTTP://Example.COM:80/PaTh?Q=1"), "http://example.com:80/PaTh?Q=1")
        self.assertEqual(dedup_identity("https://example.com/path"), "https://example.com/path")
        self.assertEqual(dedup_identity("Mixed-Case-HOST.example.COM"), "mixed-case-host.example.com")
        self.assertEqual(dedup_identity("127.0.0.1"), "127.0.0.1")


# ---------------------------------------------------------------------------
# 5. Orchestrator: scope admission for HTTPX and DNS candidates
# ---------------------------------------------------------------------------


class ScopeAdmissionTests(unittest.TestCase):
    def test_httpx_targets_outside_scope_are_refused(self):
        orchestrator = PipelineOrchestratorService()
        report: Dict[str, Any] = {"ips": [{
            "ip": "198.51.100.27",
            "input-ip-assets": [],
            "domains": [],
            "subdomains": [
                {"target": "portal.example.com", "result-httpx": []},
                {"target": "portal.example.net", "result-httpx": []},
            ],
        }]}
        targets = orchestrator.collect_resolved_http_targets(report, "example.com")
        self.assertEqual(targets, ["portal.example.com"])
        self.assertEqual(report["scope-admissions"]["httpx-denied"], ["portal.example.net"])
        # Without a target the historical behavior is preserved.
        self.assertEqual(
            orchestrator.collect_resolved_http_targets({"ips": report["ips"]}),
            ["portal.example.com", "portal.example.net"],
        )

    def test_boundary_check_rejects_lookalike_hosts(self):
        orchestrator = PipelineOrchestratorService()
        self.assertTrue(orchestrator.host_in_target_scope("api.example.com", "example.com"))
        self.assertTrue(orchestrator.host_in_target_scope("Example.COM.", "example.com"))
        self.assertFalse(orchestrator.host_in_target_scope("notexample.com", "example.com"))
        self.assertFalse(orchestrator.host_in_target_scope("example.com.evil.net", "example.com"))

    def test_dns_candidates_outside_scope_become_unresolved(self):
        class FakeInputService(InputService):
            def resolve_host_addresses(self, host):
                if host == "outsider.example.net":
                    raise AssertionError("out-of-scope host must not be resolved")
                return ["198.51.100.27"]

        orchestrator = PipelineOrchestratorService(input_service=FakeInputService())
        report: Dict[str, Any] = {"ips": [], "unresolved-assets": [], "summary": {}}
        with redirect_stdout(io.StringIO()):
            stats = orchestrator.merge_additional_assets_into_report(
                report,
                [
                    {"value": "outsider.example.net", "type": "subdomain", "notes": "DNS bruteforce"},
                    {"value": "api.example.com", "type": "subdomain", "notes": "DNS bruteforce"},
                ],
                RunConfig(ports=[80]),
                "example.com",
                source_label="DNS bruteforce",
            )
        self.assertEqual(stats["unresolved"], 1)
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(report["unresolved-assets"][0]["reason"], "outside-target-scope")
        self.assertEqual(report["ips"][0]["subdomains"][0]["target"], "api.example.com")

    def test_web_candidates_outside_scope_are_refused_before_dns(self):
        orchestrator = PipelineOrchestratorService()
        candidate = WebResultCandidateStub("outsider.example.net")
        web_result = WebDiscoveryResult(candidates=[candidate])
        report: Dict[str, Any] = {"ips": [], "unresolved-assets": [], "summary": {}}
        with tempfile.TemporaryDirectory() as directory:
            with redirect_stdout(io.StringIO()):
                with patch.object(
                    orchestrator.input_service,
                    "resolve_host_addresses",
                    side_effect=AssertionError("out-of-scope candidate must not be resolved"),
                ):
                    stats = orchestrator.run_web_candidate_standardization_stage(
                        report, web_result, RunConfig(ports=[80]),
                        Path(directory) / "report.json", httpx_path="fake",
                        target_domain="example.com",
                    )
        self.assertEqual(stats["unresolved"], 1)
        self.assertEqual(stats["accepted"], 0)
        self.assertEqual(report["unresolved-assets"][0]["reason"], "outside-target-scope")
        # Provenance keeps the refusal: nothing is silently dropped.
        self.assertEqual(
            report["asset-provenance"][0]["confirmation-status"],
            "outside-target-scope",
        )


class WebResultCandidateStub:
    """Minimal AssetCandidate stand-in (dataclass-compatible fields)."""

    def __init__(self, value: str):
        from recon_attack_surface_discovery.web_discovery.contracts import AssetCandidate

        self._candidate = AssetCandidate(
            value=value,
            kind="subdomain",
            source_type="web-discovery",
            source_url=None,
            discovery_method="html:script",
            page_depth=0,
            artifact_depth=1,
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._candidate, name)


# ---------------------------------------------------------------------------
# 6. Availability status: existence vs HTTP availability
# ---------------------------------------------------------------------------


class AvailabilityStatusTests(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_availability_matrix(self):
        status = self.orchestrator.httpx_availability_status
        self.assertEqual(status([{"status-code": 200}]), "available")
        self.assertEqual(status([{"status-code": 302}]), "available")
        self.assertEqual(status([{"status-code": 404}]), "unavailable")
        self.assertEqual(status([{"status-code": 500}]), "unavailable")
        self.assertEqual(status([{"status": "error", "exit-code": 1}]), "error")
        self.assertEqual(status([{"status": "no-http-response"}]), "unverified")
        self.assertEqual(status([]), "unverified")
        # Availability wins when several records exist (redirect chains).
        self.assertEqual(status([{"status-code": 500}, {"status-code": 200}]), "available")

    def test_apply_httpx_single_result_sets_availability(self):
        report: Dict[str, Any] = {"ips": [{
            "ip": "198.51.100.27",
            "input-ip-assets": [],
            "domains": [],
            "subdomains": [{"target": "api.example.com", "result-httpx": []}],
        }]}
        self.orchestrator.apply_httpx_single_result(
            report, "api.example.com",
            {"records": [{"url": "https://api.example.com", "status-code": 200}]},
        )
        entry = report["ips"][0]["subdomains"][0]
        self.assertEqual(entry["availability-status"], "available")
        serialized = self.orchestrator.serialize_ip_group(report["ips"][0])
        self.assertEqual(serialized["subdomains"][0]["availability-status"], "available")

    def test_unavailable_service_keeps_the_asset(self):
        report: Dict[str, Any] = {"ips": [{
            "ip": "198.51.100.27",
            "input-ip-assets": [],
            "domains": [],
            "subdomains": [{"target": "api.example.com", "result-httpx": []}],
        }]}
        self.orchestrator.apply_httpx_single_result(
            report, "api.example.com",
            {"records": [{"url": "https://api.example.com", "status-code": 503}]},
        )
        entry = report["ips"][0]["subdomains"][0]
        # The host stays a discovered asset; only the service state changed.
        self.assertEqual(entry["target"], "api.example.com")
        self.assertEqual(entry["availability-status"], "unavailable")


# ---------------------------------------------------------------------------
# 7. Supplement pass survives a skipped stage 2
# ---------------------------------------------------------------------------


class FakeSupplementSession:
    def __init__(self):
        self.policy = WebDiscoveryPolicy()
        self.budget = Budget(self.policy)
        self.ran: List[List[Seed]] = []
        self.closed = False

    def run(self, seeds, progress=None):
        self.ran.append(list(seeds))
        return WebDiscoveryResult(
            stats={"pages-processed": 1, "artifacts-inspected": 0},
            serialized_observations={"observations": [], "excluded": {}, "duplicates": 0},
            observed_ips=[],
            coverage_limits=[],
            errors=[],
        )

    def close(self):
        self.closed = True


class SupplementSessionTests(unittest.TestCase):
    def build_orchestrator(self) -> Any:
        return PipelineOrchestratorService()

    def test_supplement_opens_one_off_session_when_stage2_had_no_seeds(self):
        orchestrator = self.build_orchestrator()
        orchestrator._web_discovery_session = None
        created: List[FakeSupplementSession] = []

        class FakeService:
            def __init__(self, policy=None, resolver=None, progress=None, host_membership=None):
                self.policy = policy
                self.resolver = resolver

            def open(self, target_domain, seeds):
                session = FakeSupplementSession()
                created.append(session)
                return session

        seeds = [Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN, source_type="validated-httpx")]
        report: Dict[str, Any] = {"ips": [], "unresolved-assets": [], "summary": {}}
        run_config = RunConfig(ports=[80])
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "recon_attack_surface_discovery.services.orchestrator_service.WebDiscoveryService",
                FakeService,
            ):
                with redirect_stdout(io.StringIO()):
                    result = orchestrator.run_web_discovery_supplement_stage(
                        report, TEST_DOMAIN, run_config, Path(directory) / "report.json", seeds,
                    )
        self.assertIsNotNone(result)
        self.assertEqual(created[0].ran, [seeds])
        self.assertEqual(report["summary"]["web-discovery"]["supplement-session"], "opened-on-demand")
        # The pipeline teardown closes the lazily opened session.
        orchestrator.close_web_discovery_session()
        self.assertTrue(created[0].closed)

    def test_supplement_requires_web_discovery_enabled(self):
        orchestrator = self.build_orchestrator()
        seeds = [Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN, source_type="validated-httpx")]
        report: Dict[str, Any] = {"summary": {}}
        run_config = RunConfig(ports=[80], web_discovery=False)
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "recon_attack_surface_discovery.services.orchestrator_service.WebDiscoveryService",
                side_effect=AssertionError("supplement must not open a session when disabled"),
            ):
                with redirect_stdout(io.StringIO()):
                    result = orchestrator.run_web_discovery_supplement_stage(
                        report, TEST_DOMAIN, run_config, Path(directory) / "report.json", seeds,
                    )
        self.assertIsNone(result)

    def test_supplement_reuses_existing_session(self):
        orchestrator = self.build_orchestrator()
        session = FakeSupplementSession()
        orchestrator._web_discovery_session = session
        seeds = [Seed(url=f"http://{TEST_DOMAIN}:9/", host=TEST_DOMAIN, source_type="validated-httpx")]
        report: Dict[str, Any] = {"ips": [], "summary": {}}
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "recon_attack_surface_discovery.services.orchestrator_service.WebDiscoveryService",
                side_effect=AssertionError("existing session must be reused"),
            ):
                with redirect_stdout(io.StringIO()):
                    result = orchestrator.run_web_discovery_supplement_stage(
                        report, TEST_DOMAIN, RunConfig(ports=[80]), Path(directory) / "report.json", seeds,
                    )
        self.assertIsNotNone(result)
        self.assertEqual(session.ran, [seeds])
        self.assertNotIn("supplement-session", report.get("summary", {}).get("web-discovery", {}))


# ---------------------------------------------------------------------------
# 8. Declared resource dependencies within the artifact depth
# ---------------------------------------------------------------------------


class DeclaredDependencyDepthTests(unittest.TestCase):
    ROUTES = {
        "/robots.txt": {"body": "User-agent: *\n", "content_type": "text/plain"},
        "/": {"body": '<html><body><script src="/app.js"></script></body></html>'},
        "/app.js": {"body": "//# sourceMappingURL=/app.js.map\n", "content_type": "application/javascript"},
        "/app.js.map": {
            "json": {"version": 3, "sources": ["webpack:///src/index.ts"], "names": [], "mappings": "AAAA"},
            "content_type": "application/json",
        },
    }

    def run_with_depth(self, artifact_depth: int):
        site = FixtureSite(dict(self.ROUTES))
        try:
            policy = make_policy(site, page_depth=1, artifact_depth=artifact_depth)
            service = WebDiscoveryServiceFactory().build(policy)
            with redirect_stdout(io.StringIO()):
                result = service.run(TEST_DOMAIN, [make_seed(site, "/")])
            return site, result
        finally:
            site.close()

    def test_sourcemap_within_depth_is_fetched(self):
        site, _result = self.run_with_depth(artifact_depth=2)
        self.assertEqual(site.hit_count("/app.js"), 1)
        self.assertEqual(site.hit_count("/app.js.map"), 1)

    def test_sourcemap_beyond_depth_is_recorded_not_fetched(self):
        site, result = self.run_with_depth(artifact_depth=1)
        self.assertEqual(site.hit_count("/app.js"), 1)
        self.assertEqual(site.hit_count("/app.js.map"), 0)
        excluded = result.serialized_observations.get("excluded", {})
        self.assertGreaterEqual(excluded.get("artifact-depth-limit", 0), 1)
        limited = [
            observation for observation in result.observations
            if observation.classification_reason == "artifact-depth-limit"
            and observation.value.endswith("/app.js.map")
        ]
        self.assertEqual(len(limited), 1)


if __name__ == "__main__":
    unittest.main()
