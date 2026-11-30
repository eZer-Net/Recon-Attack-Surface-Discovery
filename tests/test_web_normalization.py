"""Tests for web_discovery.normalization: canonical URLs, dedup, redaction."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery import normalization


class CanonicalUrlTests(unittest.TestCase):
    def test_canonicalizes_scheme_host_and_drops_default_port(self):
        self.assertEqual(
            normalization.canonical_url("HTTP://Example.COM:80/path"),
            "http://example.com/path",
        )
        self.assertEqual(
            normalization.canonical_url("https://example.com:443/"),
            "https://example.com/",
        )

    def test_keeps_non_default_ports(self):
        self.assertEqual(
            normalization.canonical_url("http://example.com:8080/app"),
            "http://example.com:8080/app",
        )

    def test_removes_fragment_for_fetching(self):
        self.assertEqual(
            normalization.canonical_url("https://example.com/page#section"),
            "https://example.com/page",
        )

    def test_relative_resolution_against_base(self):
        self.assertEqual(
            normalization.canonical_url("/assets/app.js", "https://example.com/pages/index.html"),
            "https://example.com/assets/app.js",
        )
        self.assertEqual(
            normalization.canonical_url("sibling.html", "https://example.com/pages/index.html"),
            "https://example.com/pages/sibling.html",
        )
        self.assertEqual(
            normalization.canonical_url("//cdn.example.test/lib.js", "https://example.com/"),
            "https://cdn.example.test/lib.js",
        )

    def test_rejects_credentials_unknown_schemes_and_empty(self):
        self.assertIsNone(normalization.canonical_url("https://user:pass@example.com/"))
        self.assertIsNone(normalization.canonical_url("ftp://example.com/file"))
        self.assertIsNone(normalization.canonical_url("javascript:void(0)"))
        self.assertIsNone(normalization.canonical_url("   "))
        self.assertIsNone(normalization.canonical_url("not-a-url"))
        self.assertIsNone(normalization.canonical_url(None))

    def test_ipv6_host_brackets(self):
        self.assertEqual(
            normalization.canonical_url("http://[2001:db8::1]:8080/x"),
            "http://[2001:db8::1]:8080/x",
        )
        self.assertEqual(
            normalization.canonical_url("http://[2001:DB8::1]/x"),
            "http://[2001:db8::1]/x",
        )

    def test_dedup_key_strips_tracking_parameters_only(self):
        base = "https://example.com/p?utm_source=x&id=7&utm_campaign=y"
        self.assertEqual(
            normalization.dedup_key(base),
            "https://example.com/p?id=7",
        )
        # Distinct functional URLs with the same path are NOT merged.
        self.assertNotEqual(
            normalization.dedup_key("https://example.com/p?page=1"),
            normalization.dedup_key("https://example.com/p?page=2"),
        )

    def test_dedup_key_is_idempotent_on_canonical_urls(self):
        canonical = normalization.canonical_url("https://example.com/a?b=1")
        self.assertEqual(normalization.dedup_key(canonical), canonical)

    def test_report_safe_url_redacts_sensitive_query_values(self):
        redacted = normalization.report_safe_url("https://example.com/cb?token=abc123&x=1")
        self.assertEqual(redacted, "https://example.com/cb?token=REDACTED&x=1")

    def test_report_safe_url_keeps_plain_urls_untouched(self):
        url = "https://example.com/p?x=1"
        self.assertEqual(normalization.report_safe_url(url), url)
        self.assertIsNone(normalization.report_safe_url(None))

    def test_strip_query_for_artifact_referer(self):
        self.assertEqual(
            normalization.strip_query("https://example.com/p?token=abc&x=2"),
            "https://example.com/p",
        )

    def test_url_host_normalization(self):
        self.assertEqual(normalization.url_host("http://EXAMPLE.com./x"), "example.com")
        self.assertEqual(normalization.url_host("http://[2001:db8::1]:80/"), "2001:db8::1")

    def test_unique_preserves_order(self):
        self.assertEqual(normalization.unique(["b", "a", "b", "c"]), ["b", "a", "c"])


if __name__ == "__main__":
    unittest.main()
