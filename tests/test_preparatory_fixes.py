"""Preparatory-phase regression tests (stage 4).

One test per confirmed defect, written BEFORE the fix and used to
confirm each defect against the pre-fix code:

1. input-ip-assets mixed discovery-origin IPs with explicit user input;
   the address origin is recorded and preserved through merges.
2. Scope membership lived in three independent implementations. A single
   TargetScope authority is injected into every network component
   (orchestrator admissions and the web-discovery ScopeGuard alike).
3. The transport repeated a failed navigation request without checking
   the budget first; the repeat is now guarded before it goes to the
   wire, and a requeued 429 item is re-checked before its actual re-send.

All network access is strictly local (127.0.0.1 fixture servers); public
addresses in fixtures are never contacted.
"""
import sys
import unittest
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.orchestrator_service import (  # noqa: E402
    PipelineOrchestratorService,
)
from recon_attack_surface_discovery.web_discovery.budget import Budget  # noqa: E402
from recon_attack_surface_discovery.web_discovery.contracts import (  # noqa: E402
    FetchRequest,
    Seed,
    WebDiscoveryPolicy,
)
from recon_attack_surface_discovery.web_discovery.navigation import NavigationEngine  # noqa: E402
from recon_attack_surface_discovery.web_discovery.observations import ObservationLedger  # noqa: E402
from recon_attack_surface_discovery.web_discovery.scope import ScopeGuard  # noqa: E402
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport  # noqa: E402
from tests.web_fixture import FixtureSite, StaticResolver, TEST_DOMAIN  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Address origin: discovery IPs are recorded, not treated as user input
# ---------------------------------------------------------------------------


class AddressOriginTests(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_direct_ip_entries_record_discovery_origin(self):
        class Asset:
            target = "203.0.113.9"
            notes = "theHarvester"

        entry = self.orchestrator.build_direct_ip_asset_entry(Asset(), origin="discovery")
        self.assertEqual(entry["origin"], "discovery")

    def test_web_candidate_merge_marks_discovery_origin(self):
        class Asset:
            target = "203.0.113.9"
            target_type = "ip"
            notes = "web-discovery"
            target_ip = "203.0.113.9"
            target_ips = ("203.0.113.9",)
            scan_host = "203.0.113.9"

        report: Dict[str, Any] = {"ips": []}
        groups_by_ip: Dict[str, Dict[str, Any]] = {}
        self.orchestrator._merge_web_asset_into_groups(report, Asset(), groups_by_ip)
        entry = report["ips"][0]["input-ip-assets"][0]
        self.assertEqual(entry.get("origin"), "discovery")


# ---------------------------------------------------------------------------
# 2. One scope authority for every network component
# ---------------------------------------------------------------------------


class UnifiedScopeTests(unittest.TestCase):
    def test_target_scope_boundary_membership(self):
        from recon_attack_surface_discovery.services.scope import TargetScope

        scope = TargetScope("example.com")
        self.assertTrue(scope.contains_host("example.com"))
        self.assertTrue(scope.contains_host("api.example.com"))
        self.assertTrue(scope.contains_host("EXAMPLE.com"))
        self.assertFalse(scope.contains_host("notexample.com"))
        self.assertFalse(scope.contains_host("example.com.evil.test"))
        self.assertFalse(scope.contains_host(""))
        self.assertFalse(scope.contains_host("   "))

    def test_target_scope_records_denials(self):
        from recon_attack_surface_discovery.services.scope import TargetScope

        scope = TargetScope("example.com")
        scope.deny("notexample.com", "http-probe")
        scope.deny("notexample.com", "http-probe")  # duplicates collapse
        diagnostics = scope.admission_diagnostics()
        self.assertEqual(len(diagnostics), 1)
        self.assertEqual(diagnostics[0].host, "notexample.com")
        self.assertEqual(diagnostics[0].purpose, "http-probe")

    def test_scope_guard_accepts_injected_membership(self):
        from recon_attack_surface_discovery.services.scope import TargetScope

        scope = TargetScope("example.test")
        guard = ScopeGuard(
            "example.test",
            host_membership=scope.contains_host,
        )
        decision = guard.classify_url("https://notexample.test/page")
        self.assertEqual(decision.status, "external")

    def test_scope_guard_default_membership_is_unchanged(self):
        guard = ScopeGuard("example.test")
        self.assertEqual(guard.classify_url("https://api.example.test/page").status, "allowed")
        self.assertEqual(guard.classify_url("https://notexample.test/page").status, "external")

    def test_orchestrator_membership_matches_scope_authority(self):
        from recon_attack_surface_discovery.services.scope import TargetScope

        orchestrator = PipelineOrchestratorService()
        scope = TargetScope("example.com")
        for host in ("api.example.com", "notexample.com", "example.com", ""):
            self.assertEqual(orchestrator.host_in_target_scope(host, "example.com"), scope.contains_host(host))

    def test_httpx_denials_are_recorded_by_the_scope_authority(self):
        from recon_attack_surface_discovery.services.scope import TargetScope

        orchestrator = PipelineOrchestratorService()
        orchestrator._target_scope = TargetScope("example.com")
        report: Dict[str, Any] = {"ips": [{
            "ip": "203.0.113.1",
            "input-ip-assets": [],
            "domains": [{"target": "notexample.com", "result-httpx": []}],
            "subdomains": [],
        }]}
        targets = orchestrator.collect_resolved_http_targets(report, "example.com")
        self.assertEqual(targets, [])
        self.assertEqual(report["scope-admissions"]["httpx-denied"], ["notexample.com"])
        self.assertEqual(orchestrator._target_scope.admission_diagnostics()[0].host, "notexample.com")


# ---------------------------------------------------------------------------
# 3. Budget is checked before every actual repeated request
# ---------------------------------------------------------------------------


class RepeatRequestBudgetTests(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/flaky": {"responses": [{"hang": 0.2}, {"status": 200, "body": "ok"}]},
            "/rate": {"status": 429, "retry_after": "0", "body": "slow down"},
            # A real robots body prevents the sitemap fallback fetch, so
            # the bootstrap costs exactly one request.
            "/robots.txt": {"body": "User-agent: *\nAllow: /\n"},
        })

    def tearDown(self):
        self.site.close()

    def policy(self, **overrides) -> WebDiscoveryPolicy:
        defaults = dict(
            request_pause=0.0,
            time_limit=30.0,
            user_agent="preparatory-tests/1.0",
            allowed_ports={"http": [80, self.site.port], "https": [443, self.site.port]},
        )
        defaults.update(overrides)
        return WebDiscoveryPolicy(**defaults)

    def navigation_request(self, guard) -> FetchRequest:
        return FetchRequest(
            url=self.site.url("/flaky"),
            purpose="navigation",
            resource_kind="page",
            connect_host="127.0.0.1",
            port=self.site.port,
            retry_guard=guard,
        )

    def test_transport_resend_is_prevented_when_budget_is_exhausted(self):
        # Defect: the transparent stale-socket resend went to the wire
        # without a budget check.
        policy = self.policy(max_requests=1)
        budget = Budget(policy)
        budget.charge_request(TEST_DOMAIN)  # the navigation loop charges before fetching
        client = HttpTransport(policy)
        request = self.navigation_request(lambda: budget.request_allowed(TEST_DOMAIN))
        try:
            response = client.fetch(request)
        finally:
            client.close()
        self.assertEqual(response.status, None)
        self.assertEqual(response.stop_reason, "retry-budget-exhausted")
        self.assertEqual(client.wire_requests, 1)
        self.assertEqual(self.site.hit_count("/flaky"), 1)

    def test_transport_resend_happens_when_budget_allows(self):
        policy = self.policy(max_requests=10)
        budget = Budget(policy)
        budget.charge_request(TEST_DOMAIN)
        client = HttpTransport(policy)
        request = self.navigation_request(lambda: budget.request_allowed(TEST_DOMAIN))
        try:
            response = client.fetch(request)
        finally:
            client.close()
        self.assertEqual(response.status, 200)
        self.assertEqual(client.wire_requests, 2)
        self.assertEqual(self.site.hit_count("/flaky"), 2)

    def test_requeued_rate_limited_item_is_budget_checked_before_resend(self):
        # The first fetch answers 429 and the item is requeued; when the
        # budget is exhausted by then, the actual re-send must not happen.
        # Budget: 1 robots bootstrap + 1 seed fetch (429) — the requeued
        # re-send would be request #3 and must be refused.
        policy = self.policy(max_requests=2)
        scope = ScopeGuard(
            TEST_DOMAIN,
            resolver=StaticResolver(answers={TEST_DOMAIN: ["127.0.0.1"]}),
            allowed_ports={"http": [80, self.site.port], "https": [443]},
        )
        engine = NavigationEngine(
            policy=policy,
            scope=scope,
            transport=HttpTransport(policy),
            ledger=ObservationLedger(policy.max_records),
            budget=Budget(policy),
            seed_hosts={TEST_DOMAIN},
        )
        seed = Seed(url=self.site.url("/rate"), host=TEST_DOMAIN, source_type="test")
        try:
            engine.run([seed])
        finally:
            engine.transport.close()
        self.assertEqual(self.site.hit_count("/rate"), 1)
        self.assertIn("budget-requests", engine.ledger.excluded)


if __name__ == "__main__":
    unittest.main()
