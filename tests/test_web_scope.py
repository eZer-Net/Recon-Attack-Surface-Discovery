"""Tests for web_discovery.scope: the single permission authority."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery.scope import ScopeGuard
from tests.web_fixture import StaticResolver


def guard(resolver=None, allowed_ports=None, target="example.test"):
    return ScopeGuard(
        target,
        resolver=resolver or StaticResolver(answers={}),
        allowed_ports=allowed_ports,
    )


class ClassifyUrlTests(unittest.TestCase):
    def test_in_scope_url_allowed(self):
        decision = guard().classify_url("https://api.example.test/v1")
        self.assertEqual(decision.status, "allowed")
        self.assertEqual(decision.url, "https://api.example.test/v1")

    def test_domain_boundary_is_respected(self):
        scope = guard()
        self.assertTrue(scope.host_in_scope("example.test"))
        self.assertTrue(scope.host_in_scope("api.example.test"))
        self.assertTrue(scope.host_in_scope("deep.api.example.test"))
        self.assertFalse(scope.host_in_scope("notexample.test"))
        self.assertFalse(scope.host_in_scope("example.test.evil.org"))
        self.assertFalse(scope.host_in_scope(""))

    def test_external_url_classified(self):
        decision = guard().classify_url("https://external.example.org/page")
        self.assertEqual(decision.status, "external")
        self.assertEqual(decision.reason, "outside-target-scope")

    def test_non_standard_port_rejected_under_standard_policy(self):
        decision = guard().classify_url("http://example.test:8443/")
        self.assertEqual(decision.status, "bad-port")

    def test_custom_allowed_ports_accept_non_standard_port(self):
        scope = guard(allowed_ports={"http": [80, 8080]})
        decision = scope.classify_url("http://example.test:8080/")
        self.assertEqual(decision.status, "allowed")

    def test_embedded_credentials_rejected(self):
        decision = guard().classify_url("https://user:pass@example.test/")
        self.assertEqual(decision.status, "credentials")

    def test_websocket_classified_as_observation(self):
        decision = guard().classify_url("wss://rt.example.test/socket")
        self.assertEqual(decision.status, "websocket")

    def test_invalid_values(self):
        for raw in ("javascript:void(0)", "ftp://example.test/x", "not a url"):
            with self.subTest(raw=raw):
                self.assertEqual(guard().classify_url(raw).status, "invalid")

    def test_relative_resolution_uses_base(self):
        decision = guard().classify_url("/next", base="https://example.test/page")
        self.assertEqual(decision.status, "allowed")
        self.assertEqual(decision.url, "https://example.test/next")


class VerifyHostTests(unittest.TestCase):
    # 8.8.8.8 / 8.8.4.4 are genuinely public; TEST-NET documentation ranges
    # (203.0.113.0/24) are intentionally treated as restricted by the guard.
    def test_resolved_host_returns_connect_address(self):
        resolver = StaticResolver(answers={"example.test": ["8.8.8.8", "8.8.4.4"]})
        check = guard(resolver).verify_host("example.test")
        self.assertTrue(check.ok)
        self.assertEqual(check.addresses, ["8.8.8.8", "8.8.4.4"])
        self.assertEqual(check.connect_host, "8.8.8.8")

    def test_unresolved_host_is_blocked(self):
        check = guard().verify_host("missing.example.test")
        self.assertFalse(check.ok)
        self.assertEqual(check.reason, "dns-not-resolved")

    def test_dns_rebinding_suspected_on_mismatched_answers(self):
        resolver = StaticResolver(
            answers={},
            sequence={"example.test": [["8.8.8.8"], ["8.8.4.4"]]},
        )
        check = guard(resolver).verify_host("example.test")
        self.assertFalse(check.ok)
        self.assertEqual(check.reason, "dns-rebinding-suspected")

    def test_stable_answers_pass_double_resolution(self):
        resolver = StaticResolver(
            answers={},
            sequence={"example.test": [["8.8.8.8"], ["8.8.8.8"]]},
        )
        check = guard(resolver).verify_host("example.test")
        self.assertTrue(check.ok)

    def test_restricted_addresses_blocked_for_discovered_hosts(self):
        resolver = StaticResolver(answers={"internal.example.test": ["127.0.0.1"]})
        check = guard(resolver).verify_host("internal.example.test", trusted=False)
        self.assertFalse(check.ok)
        self.assertEqual(check.reason, "restricted-address")
        self.assertEqual(check.restricted_blocked, ["127.0.0.1"])

    def test_trusted_seeds_may_use_restricted_addresses(self):
        resolver = StaticResolver(answers={"example.test": ["127.0.0.1"]})
        check = guard(resolver).verify_host("example.test", trusted=True)
        self.assertTrue(check.ok)
        self.assertEqual(check.connect_host, "127.0.0.1")

    def test_mixed_addresses_connect_to_public_one(self):
        resolver = StaticResolver(answers={"example.test": ["127.0.0.1", "8.8.8.8"]})
        check = guard(resolver).verify_host("example.test", trusted=False)
        self.assertTrue(check.ok)
        self.assertEqual(check.connect_host, "8.8.8.8")
        self.assertEqual(check.restricted_blocked, ["127.0.0.1"])

    def test_verification_is_cached(self):
        resolver = StaticResolver(answers={"example.test": ["8.8.8.8"]})
        scope = guard(resolver)
        first = scope.verify_host("example.test")
        second = scope.verify_host("example.test")
        self.assertEqual(len(resolver.calls), 2)  # double-resolve once, then cache
        self.assertIs(first, second)


if __name__ == "__main__":
    unittest.main()
