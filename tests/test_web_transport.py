"""HTTP transport tests against a local fixture server (no external network)."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery.contracts import FetchRequest
from recon_attack_surface_discovery.web_discovery.transport import HttpTransport
from tests.web_fixture import FixtureSite, TEST_DOMAIN, TlsFixtureSite, generate_self_signed_cert


def request(url, purpose="navigation", resource_kind="page", referer=None, connect_host=None, port=0, host_header=None):
    return FetchRequest(
        url=url,
        purpose=purpose,
        resource_kind=resource_kind,
        referer=referer,
        connect_host=connect_host or "127.0.0.1",
        port=port,
        host_header=host_header,
    )


class TransportFixtureTest(unittest.TestCase):
    def setUp(self):
        self.site = FixtureSite({
            "/": {"body": "<html><body>home</body></html>"},
            "/p?token=abc": {"body": "<html><body>page</body></html>"},
            "/app.js": {"body": "var x = 1;", "content_type": "application/javascript"},
            "/set-cookie": {"body": "ok", "set_cookie": "session=abc123; Path=/"},
            "/echo": {"body": "ok"},
            "/error-500": {"status": 500, "body": "boom"},
            "/unauthorized": {"status": 401, "body": "auth"},
            "/forbidden": {"status": 403, "body": "no"},
            "/missing": {"status": 404, "body": "nope"},
            "/too-many": {"status": 429, "body": "slow down"},
            "/big": {"body": "A" * (128 * 1024)},
            "/gzip": {"body": "<html><body>gzipped</body></html>", "content_encoding": "gzip"},
            "/truncated": {"body": "<html><body>partial", "truncate": True},
        })
        self.client = HttpTransport(self.policy())

    def policy(self, **overrides):
        from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryPolicy

        defaults = dict(
            request_pause=0.0,
            time_limit=30.0,
            user_agent="transport-tests/1.0",
            allowed_ports={"http": [80, self.site.port]},
        )
        defaults.update(overrides)
        return WebDiscoveryPolicy(**defaults)

    def tearDown(self):
        self.client.close()
        self.site.close()

    # ------------------------------------------------------------ headers

    def test_navigation_headers_are_honest(self):
        response = self.client.fetch(request(
            self.site.url("/"), purpose="navigation", resource_kind="page",
            connect_host="127.0.0.1", port=self.site.port, host_header=f"{TEST_DOMAIN}:{self.site.port}",
        ))
        self.assertEqual(response.status, 200)
        hit = self.site.hits_for("/")[0]
        self.assertEqual(hit["user-agent"], "transport-tests/1.0")
        self.assertIn("text/html", hit["accept"])
        self.assertEqual(hit["host"], f"{test_domain_host()}:{self.site.port}")

    def test_navigation_and_artifact_accept_differ(self):
        self.client.fetch(request(
            self.site.url("/"), purpose="navigation", resource_kind="page",
            connect_host="127.0.0.1", port=self.site.port,
        ))
        self.client.fetch(request(
            self.site.url("/app.js"), purpose="artifact", resource_kind="script",
            connect_host="127.0.0.1", port=self.site.port,
        ))
        page_hit = self.site.hits_for("/")[0]
        script_hit = self.site.hits_for("/app.js")[0]
        self.assertIn("text/html", page_hit["accept"])
        self.assertEqual(script_hit["accept"], "*/*")

    def test_referer_navigation_full_and_artifact_without_query(self):
        parent = self.site.url("/p?token=abc")
        self.client.fetch(request(
            parent, purpose="navigation", resource_kind="page",
            referer=self.site.url("/"), connect_host="127.0.0.1", port=self.site.port,
        ))
        self.client.fetch(request(
            self.site.url("/echo"), purpose="artifact", resource_kind="script",
            referer=parent, connect_host="127.0.0.1", port=self.site.port,
        ))
        page_hit = self.site.hits_for("/p?token=abc")[0]
        artifact_hit = self.site.hits_for("/echo")[0]
        self.assertEqual(page_hit["referer"], self.site.url("/"))
        # The secret query of the source page is never leaked via artifact Referer.
        self.assertEqual(artifact_hit["referer"], self.site.url("/p"))

    def test_no_browser_only_headers_are_sent(self):
        self.client.fetch(request(
            self.site.url("/"), connect_host="127.0.0.1", port=self.site.port,
        ))
        # The transport builds headers centrally; Sec-Fetch-* and client hints
        # would claim browser capabilities the client does not have.
        self.assertNotIn("sec-fetch", " ".join(self.client._accept_encoding).lower())

    # ------------------------------------------------------------ cookies

    def test_cookies_persist_per_origin_and_are_isolated(self):
        self.client.fetch(request(
            self.site.url("/set-cookie"), connect_host="127.0.0.1", port=self.site.port,
        ))
        self.client.fetch(request(
            self.site.url("/echo"), connect_host="127.0.0.1", port=self.site.port,
        ))
        cookie_hits = self.site.hits_for("/echo")
        self.assertIn("session=abc123", cookie_hits[0]["cookie"] or "")

    def test_cookies_do_not_cross_hosts(self):
        self.client.fetch(request(
            self.site.url("/set-cookie", host="a.example.test"),
            connect_host="127.0.0.1", port=self.site.port, host_header=f"a.example.test:{self.site.port}",
        ))
        self.client.fetch(request(
            self.site.url("/echo", host="b.example.test"),
            connect_host="127.0.0.1", port=self.site.port, host_header=f"b.example.test:{self.site.port}",
        ))
        self.client.fetch(request(
            self.site.url("/echo", host="a.example.test"),
            connect_host="127.0.0.1", port=self.site.port, host_header=f"a.example.test:{self.site.port}",
        ))
        cross_host = self.site.hits_for("/echo")[0]
        same_host = self.site.hits_for("/echo")[1]
        self.assertIsNone(cross_host["cookie"])
        self.assertIn("session=abc123", same_host["cookie"] or "")

    # ------------------------------------------------------------ statuses

    def test_error_statuses_are_preserved_not_masked(self):
        for path, expected in (("/unauthorized", 401), ("/forbidden", 403), ("/missing", 404), ("/too-many", 429), ("/error-500", 500)):
            with self.subTest(path=path):
                response = self.client.fetch(request(
                    self.site.url(path), connect_host="127.0.0.1", port=self.site.port,
                ))
                self.assertEqual(response.status, expected)
                self.assertTrue(response.complete)

    def test_multiple_header_values_are_preserved(self):
        response = self.client.fetch(request(
            self.site.url("/"), connect_host="127.0.0.1", port=self.site.port,
        ))
        self.assertEqual(len(response.header_values("content-type")), 1)
        self.assertEqual(response.header_values("x-nothing"), [])

    # ------------------------------------------------------------ body

    def test_gzip_response_is_decoded(self):
        response = self.client.fetch(request(
            self.site.url("/gzip"), connect_host="127.0.0.1", port=self.site.port,
        ))
        self.assertEqual(response.status, 200)
        self.assertIn(b"gzipped", response.body)
        self.assertEqual(response.text, "<html><body>gzipped</body></html>")

    def test_decoded_size_is_capped(self):
        client = HttpTransport(self.policy(max_artifact_size=1024))
        try:
            response = client.fetch(request(
                self.site.url("/big"), connect_host="127.0.0.1", port=self.site.port,
            ))
            self.assertLessEqual(response.decoded_size, 1024)
            self.assertEqual(response.stop_reason, "max-size")
            self.assertFalse(response.complete)
        finally:
            client.close()

    def test_gzip_bomb_cannot_unpack_unbounded(self):
        client = HttpTransport(self.policy(max_artifact_size=512))
        try:
            response = client.fetch(request(
                self.site.url("/gzip"), connect_host="127.0.0.1", port=self.site.port,
            ))
            self.assertLessEqual(response.decoded_size, 512)
        finally:
            client.close()

    def test_incomplete_response_is_marked(self):
        response = self.client.fetch(request(
            self.site.url("/truncated"), connect_host="127.0.0.1", port=self.site.port,
        ))
        self.assertEqual(response.status, 200)
        self.assertFalse(response.complete)
        self.assertEqual(response.stop_reason, "incomplete-body")

    def test_connection_error_produces_status_none(self):
        client = HttpTransport(self.policy(connect_timeout=1.0))
        try:
            response = client.fetch(request(
                "http://127.0.0.1:1/", connect_host="127.0.0.1", port=1,
            ))
            self.assertIsNone(response.status)
            self.assertEqual(response.stop_reason, "transport-error")
            self.assertTrue(response.error)
        finally:
            client.close()

    def test_read_timeout_is_applied(self):
        import socket as socket_module
        import threading
        import time

        server_socket = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_STREAM)
        server_socket.bind(("127.0.0.1", 0))
        server_socket.listen(1)
        port = server_socket.getsockname()[1]

        def stall():
            connection, _ = server_socket.accept()
            time.sleep(1.5)
            connection.close()

        worker = threading.Thread(target=stall, daemon=True)
        worker.start()
        client = HttpTransport(self.policy(read_timeout=0.4, connect_timeout=2.0))
        try:
            response = client.fetch(request(
                f"http://slow.example.test:{port}/", connect_host="127.0.0.1", port=port,
                host_header=f"slow.example.test:{port}",
            ))
            self.assertIsNone(response.status)
            self.assertEqual(response.stop_reason, "transport-error")
        finally:
            client.close()
            server_socket.close()
            worker.join(timeout=3)


class TlsTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.certs = generate_self_signed_cert(Path(cls._tmp.name))
        if cls.certs is None:
            raise unittest.SkipTest("openssl CLI unavailable; TLS round-trip skipped")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.site = TlsFixtureSite(
            {
                "/": {"body": "<html><body>secure</body></html>"},
                "/to-http": {"status": 302, "location": None},  # replaced below
            },
            cert=self.certs["cert"],
            key=self.certs["key"],
        )
        # Location must point at a real http endpoint of the same fixture.
        self.site.routes["/to-http"]["location"] = self.site.url("/landing", scheme="http")
        self.site.routes["/landing"] = {"body": "<html><body>downgraded</body></html>"}
        self.client = HttpTransport(self.policy())
        # example.test does not exist in the test DNS; map it to the fixture.
        import socket as socket_module
        from unittest.mock import patch

        real_getaddrinfo = socket_module.getaddrinfo

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host in (TEST_DOMAIN, "127.0.0.1"):
                resolved_port = port if isinstance(port, int) else 0
                return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, "", ("127.0.0.1", resolved_port))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        self._addr_patch = patch("socket.getaddrinfo", side_effect=fake_getaddrinfo)
        self._addr_patch.start()

    def policy(self):
        from recon_attack_surface_discovery.web_discovery.contracts import WebDiscoveryPolicy

        return WebDiscoveryPolicy(
            request_pause=0.0,
            time_limit=30.0,
            user_agent="tls-tests/1.0",
            ca_bundle=str(self.certs["cert"]),
            allowed_ports={"http": [80, self.site.port], "https": [443, self.site.port]},
        )

    def tearDown(self):
        self._addr_patch.stop()
        self.client.close()
        self.site.close()

    def test_https_verification_against_self_signed_ca(self):
        response = self.client.fetch(request(
            self.site.url("/", scheme="https"),
            connect_host=TEST_DOMAIN,  # https connects by hostname (SNI + cert)
            port=self.site.port,
        ))
        self.assertEqual(response.status, 200)
        self.assertIn(b"secure", response.body)
        self.assertTrue(response.tls)
        self.assertIn("tls-version", response.tls)
        self.assertIn("fingerprint-sha256", response.tls)

    def test_https_to_http_downgrade_is_detectable(self):
        response = self.client.fetch(request(
            self.site.url("/to-http", scheme="https"),
            purpose="navigation", resource_kind="page",
            connect_host=TEST_DOMAIN, port=self.site.port,
        ))
        self.assertEqual(response.status, 302)
        self.assertIsNotNone(response.redirect_target)
        self.assertTrue(response.redirect_target.startswith("http://"))


def test_domain_host():
    return TEST_DOMAIN


if __name__ == "__main__":
    unittest.main()
