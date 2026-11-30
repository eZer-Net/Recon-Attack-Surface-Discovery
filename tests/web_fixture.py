"""Shared local fixture site for Web Discovery tests.

A ThreadingHTTPServer bound to 127.0.0.1 that records every request.
Routes are plain dicts; no external services are ever contacted.
"""
from __future__ import annotations

import gzip
import json
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

from recon_attack_surface_discovery.web_discovery.contracts import Seed, WebDiscoveryPolicy

BOOTSTRAP_PATHS = {"/robots.txt", "/sitemap.xml"}
TEST_DOMAIN = "example.test"


class QuietServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that does not print client-side socket noise.

    Truncated-response tests intentionally abort connections; the resulting
    ConnectionResetError on the server thread is expected and must not
    pollute the test output.
    """

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class FixtureSite:
    """Configurable static site with per-request recording."""

    def __init__(self, routes: Dict[str, Dict[str, Any]]):
        self.routes = routes
        self.hits: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # silence
                pass

            def do_GET(self):  # noqa: N802
                route = fixture.routes.get(self.path, {}) or fixture.routes.get("__default__", {})
                responses = route.get("responses")
                if responses:
                    # Sequential variants: the first hit uses responses[0],
                    # the last one repeats. Enables 429-then-200 sequences.
                    with fixture._lock:
                        variant = responses.pop(0) if len(responses) > 1 else responses[0]
                    route = {**route, **variant}
                with fixture._lock:
                    fixture.hits.append({
                        "path": self.path,
                        "pathname": self.path.split("?", 1)[0].split("#", 1)[0],
                        "host": (self.headers.get("Host") or "").lower(),
                        "referer": self.headers.get("Referer"),
                        "cookie": self.headers.get("Cookie"),
                        "user-agent": self.headers.get("User-Agent"),
                        "accept": self.headers.get("Accept"),
                        "accept-encoding": self.headers.get("Accept-Encoding"),
                    })
                if route.get("hang"):
                    # Accept the request, then stay silent: the client hits
                    # its read timeout with an established connection (peer
                    # exists, no response status).
                    time.sleep(float(route["hang"]))
                    self.close_connection = True
                    return
                status = int(route.get("status", 200))
                if route.get("location"):
                    self.send_response(status)
                    self.send_header("Location", route["location"])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = route.get("body", b"")
                if isinstance(body, str):
                    body = body.encode("utf-8")
                ctype = route.get("content_type", "text/html; charset=utf-8")
                if route.get("json"):
                    body = json.dumps(route["json"]).encode("utf-8")
                    ctype = route.get("content_type", "application/json")
                encoding = route.get("content_encoding")
                if encoding == "gzip":
                    body = gzip.compress(body)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                if encoding:
                    self.send_header("Content-Encoding", encoding)
                if route.get("retry_after"):
                    self.send_header("Retry-After", str(route["retry_after"]))
                if route.get("set_cookie"):
                    self.send_header("Set-Cookie", route["set_cookie"])
                declared = len(body) + (100 if route.get("truncate") else int(route.get("pad_length", 0)))
                self.send_header("Content-Length", str(declared))
                self.end_headers()
                self.wfile.write(body)
                if route.get("truncate"):
                    self.close_connection = True

        self.server = QuietServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    # ---------------------------------------------------------------- api

    def url(self, path: str = "/", host: Optional[str] = None, scheme: str = "http") -> str:
        name = host or TEST_DOMAIN
        return f"{scheme}://{name}:{self.port}{path}"

    def ip_url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def requested_paths(self) -> List[str]:
        with self._lock:
            return [hit["path"] for hit in self.hits]

    def hit_count(self, path: str) -> int:
        return len(self.hits_for(path))

    def content_paths(self) -> List[str]:
        """Requested paths excluding the robots/sitemap bootstrap."""
        return [path for path in self.requested_paths() if path not in BOOTSTRAP_PATHS]

    def hits_for(self, path: str) -> List[Dict[str, Any]]:
        """Hits whose request path (with or without the query string) equals
        the given path."""
        with self._lock:
            return [
                hit for hit in self.hits
                if hit["path"] == path or hit.get("pathname") == path
            ]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class StaticResolver:
    """Resolver with canned answers; supports differing consecutive answers
    (DNS rebinding simulation)."""

    def __init__(self, answers: Dict[str, List[str]], sequence: Optional[Dict[str, List[List[str]]]] = None):
        self.answers = answers
        self.sequence = sequence or {}
        self.calls: List[str] = []

    def __call__(self, host: str) -> List[str]:
        self.calls.append(host)
        queue = self.sequence.get(host)
        if queue:
            return queue.pop(0) if len(queue) > 1 else queue[0]
        return self.answers.get(host, [])


def make_policy(site: FixtureSite, **overrides) -> WebDiscoveryPolicy:
    defaults = dict(
        page_depth=5,
        artifact_depth=1,
        request_pause=0.0,
        time_limit=30.0,
        user_agent="recon-web-discovery-tests/1.0",
        allowed_ports={"http": [80, site.port], "https": [443, site.port]},
    )
    defaults.update(overrides)
    return WebDiscoveryPolicy(**defaults)


def make_seed(site: FixtureSite, path: str = "/", host: Optional[str] = None) -> Seed:
    name = host or TEST_DOMAIN
    return Seed(url=site.url(path, host=name), host=name, source_type="test")


def static_resolver(ip: str = "127.0.0.1") -> StaticResolver:
    return StaticResolver(answers={TEST_DOMAIN: [ip]})


def generate_self_signed_cert(directory: Path, common_name: str = TEST_DOMAIN) -> Optional[Dict[str, Path]]:
    """Try to build a self-signed certificate with the openssl CLI.

    Returns {"cert": ..., "key": ...} or None when openssl is unavailable
    or refuses the options (the TLS tests then skip themselves).
    """
    cert_path = directory / "fixture-cert.pem"
    key_path = directory / "fixture-key.pem"
    command = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path), "-days", "2",
        "-subj", f"/CN={common_name}",
        "-addext", f"subjectAltName=DNS:{common_name},IP:127.0.0.1",
    ]
    try:
        completed = subprocess.run(command, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0 or not cert_path.is_file():
        return None
    return {"cert": cert_path, "key": key_path}


class TlsFixtureSite(FixtureSite):
    """FixtureSite wrapped in TLS with a self-signed certificate."""

    def __init__(self, routes: Dict[str, Dict[str, Any]], cert: Path, key: Path):
        super().__init__(routes)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
