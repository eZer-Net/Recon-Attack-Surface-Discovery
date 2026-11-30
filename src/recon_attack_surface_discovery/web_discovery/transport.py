"""HTTP transport for Web Discovery.

One stdlib-only client (http.client): HTTP/1.1 with keep-alive pooling,
per-origin cookie jars, verified TLS, honest headers, controlled size
limits and no automatic redirects — every redirect hop is decided by the
navigation layer after a scope check.

Dependency note: the project ships with zero runtime dependencies. The
Python `httpx` library would add HTTP/2 and Brotli/Zstandard, but HTTP/1.1
is sufficient for discovery-grade fetching: every inspected server in scope
speaks HTTP/1.1, and a server that requires HTTP/2-only fails cleanly and
is recorded as a coverage limitation. Compression is limited to the
algorithms the client can decode without third-party modules (gzip,
deflate); brotli/zstandard are advertised only when their modules happen
to be importable.
"""
from __future__ import annotations

import http.client
import http.cookiejar
import ipaddress
import socket
import ssl
import urllib.parse
import urllib.request
import zlib
from typing import Dict, List, Optional, Tuple

from recon_attack_surface_discovery.web_discovery import classification, normalization
from recon_attack_surface_discovery.web_discovery.contracts import FetchRequest, FetchResponse, WebDiscoveryPolicy

CHUNK_SIZE = 65536


def _optional_module(name: str):
    try:
        return __import__(name)
    except Exception:
        return None


class HttpTransport:
    """Pooled HTTP/1.1 client. One instance serves the whole discovery run.

    Safety model: every connection is dialed to the verified address from
    the navigation layer (``request.connect_host``) and the actual socket
    peer is verified against ``request.expected_addresses`` BEFORE any
    request bytes are sent. An unexpected peer aborts the request with
    stop reason ``peer-mismatch`` — nothing reaches the network.
    """

    def __init__(self, policy: WebDiscoveryPolicy):
        self.policy = policy
        self._connections: Dict[Tuple[str, str, int, str], http.client.HTTPConnection] = {}
        self._cookie_jars: Dict[Tuple[str, str, int], http.cookiejar.CookieJar] = {}
        self._accept_encoding = self._detect_accept_encoding()
        # Every request handed to the wire (attempted send), including
        # internal transparent retries — the caller budgets them.
        self.wire_requests = 0
        self.audit = None

    # ------------------------------------------------------------ public API

    def fetch(self, request: FetchRequest) -> FetchResponse:
        """Execute a single GET (no redirect following). Transport failures
        produce a response with status=None and a sanitized stop reason —
        the caller keeps full control and previously received data."""
        before = self.wire_requests
        try:
            parsed = urllib.parse.urlsplit(request.url)
            scheme = parsed.scheme
            host_for_jar = (parsed.hostname or "").lower()
            port = parsed.port or (443 if scheme == "https" else 80)
            jar = self._cookie_jar_for(scheme, host_for_jar, port)
            headers = self.build_request_headers(request, jar)
            # Validate before connecting: malformed Unicode or control
            # characters in a request target/header are per-resource errors.
            target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            target.encode("ascii")
            for name, value in headers.items():
                name.encode("ascii")
                value.encode("latin-1")
                if "\r" in value or "\n" in value:
                    raise ValueError("invalid header")
            response = self._execute(scheme, parsed, request, headers, jar)
        except (UnicodeError, ValueError) as exc:
            response = FetchResponse(request.url, request.url, "GET", None, None,
                                     complete=False, stop_reason="invalid-request-encoding",
                                     error=type(exc).__name__)
        response.wire_attempts = self.wire_requests - before
        if self.audit is not None:
            try:
                self.audit(request, response)
            except Exception:
                # Diagnostics must never invalidate an already received response.
                pass
        return response

    def close_pool(self) -> None:
        """Drop pooled sockets between passes; per-origin cookie jars
        survive so one stage keeps a single consistent client identity."""
        for connection in list(self._connections.values()):
            try:
                connection.close()
            except Exception:
                pass
        self._connections.clear()

    def close(self) -> None:
        self.close_pool()
        self._cookie_jars.clear()

    # ------------------------------------------------------------- plumbing

    def _execute(
        self,
        scheme: str,
        parsed: urllib.parse.SplitResult,
        request: FetchRequest,
        headers: Dict[str, str],
        jar: http.cookiejar.CookieJar,
    ) -> FetchResponse:
        # For https the pool is keyed per TLS server name: two hostnames
        # behind one IP must never share a negotiated TLS session.
        tls_name = (parsed.hostname or "").lower() if scheme == "https" else ""
        connect_key = (scheme, request.connect_host, request.port, tls_name)
        host_for_jar = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        path_url = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        last_error: Optional[str] = None
        peer_seen: Optional[str] = None
        for attempt in (0, 1):  # one transparent retry on a stale pooled socket
            connection = self._connection_for(connect_key, scheme, parsed, request)
            try:
                if connection.sock is None:
                    # Connect explicitly so the peer can be verified before
                    # any request byte leaves this process.
                    connection.connect()
                peer_seen = self._connection_peer(connection)
                if not self._peer_matches(peer_seen, request):
                    self._drop_connection(connect_key)
                    return FetchResponse(
                        request_url=request.url,
                        response_url=request.url,
                        method="GET",
                        status=None,
                        http_version=None,
                        complete=False,
                        stop_reason="peer-mismatch",
                        error="connect peer not in verified addresses",
                        peer_address=peer_seen,
                    )
                if connection.sock is not None:
                    connection.sock.settimeout(self.policy.read_timeout)
                self.wire_requests += 1
                connection.request("GET", path_url, headers=headers)
                raw = connection.getresponse()
                response = self._read_response(
                    request, connection, raw, scheme, host_for_jar, port, jar,
                    sock=getattr(connection, "sock", None),
                )
                if not response.complete:
                    # The body read stopped early (size cap, read timeout,
                    # truncation, decode failure): unread bytes may remain
                    # on the socket, so this connection must never be
                    # reused — the next response on it would be garbage
                    # (ResponseNotReady / misparsed body).
                    self._drop_connection(connect_key)
                return response
            except (OSError, http.client.HTTPException) as exc:
                last_error = self._sanitize_error(exc)
                if peer_seen is None:
                    peer_seen = self._connection_peer(connection)
                self._drop_connection(connect_key)
                if attempt == 0 and request.purpose == "navigation":
                    # The repeat is a real network operation: the budget
                    # gate is consulted BEFORE the second request goes to
                    # the wire (fix: the resend used to bypass the budget).
                    guard = request.retry_guard
                    if guard is not None:
                        stop = guard()
                        if stop is not None:
                            return FetchResponse(
                                request_url=request.url,
                                response_url=request.url,
                                method="GET",
                                status=None,
                                http_version=None,
                                complete=False,
                                stop_reason="retry-budget-exhausted",
                                error=f"repeat request refused by budget: {stop}",
                                peer_address=peer_seen,
                            )
                    continue
                break
        return FetchResponse(
            request_url=request.url,
            response_url=request.url,
            method="GET",
            status=None,
            http_version=None,
            complete=False,
            stop_reason="transport-error",
            error=last_error,
            peer_address=peer_seen,
        )

    @staticmethod
    def _connection_peer(connection: http.client.HTTPConnection) -> Optional[str]:
        """Remote IP of an established connection, None when unavailable."""
        sock = getattr(connection, "sock", None)
        if sock is None:
            return None
        try:
            peer = sock.getpeername()
        except Exception:
            return None
        if not peer:
            return None
        address = peer[0] if isinstance(peer, (tuple, list)) and peer else None
        if not isinstance(address, str) or not address:
            return None
        try:
            return str(ipaddress.ip_address(address))
        except ValueError:
            return None

    @staticmethod
    def _peer_matches(peer: Optional[str], request: FetchRequest) -> bool:
        """Pre-send admission: the actual socket peer must be one of the
        addresses verified by the scope guard. An empty expectation list
        skips the check (direct-IP requests without a verified host)."""
        if not request.expected_addresses:
            return True
        if not peer:
            return False
        expected: Dict[str, None] = {}
        for address in request.expected_addresses:
            try:
                expected[str(ipaddress.ip_address(address))] = None
            except ValueError:
                continue
        return peer in expected

    def _connection_for(
        self,
        key: Tuple[str, str, int, str],
        scheme: str,
        parsed: urllib.parse.SplitResult,
        request: FetchRequest,
    ) -> http.client.HTTPConnection:
        connection = self._connections.get(key)
        if connection is not None:
            return connection
        timeout = self.policy.connect_timeout
        if scheme == "https":
            context = ssl.create_default_context()
            if self.policy.ca_bundle:
                context.load_verify_locations(cafile=self.policy.ca_bundle)
            connection = _PinnedHTTPSConnection(
                (parsed.hostname or "").lower(),
                request.port,
                timeout=timeout,
                context=context,
                connect_address=request.connect_host,
            )
        else:
            connection = http.client.HTTPConnection(request.connect_host, request.port, timeout=timeout)
        self._connections[key] = connection
        return connection

    def _drop_connection(self, key: Tuple[str, str, int, str]) -> None:
        connection = self._connections.pop(key, None)
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass

    def _read_response(
        self,
        request: FetchRequest,
        connection: http.client.HTTPConnection,
        raw: http.client.HTTPResponse,
        scheme: str,
        host_for_jar: str,
        port: int,
        jar: http.cookiejar.CookieJar,
        sock=None,
    ) -> FetchResponse:
        headers: List[Tuple[str, str]] = [(str(key), str(value)) for key, value in raw.getheaders()]
        content_type_header = ""
        for key, value in headers:
            if key.lower() == "content-type":
                content_type_header = value
        media_type, charset = classification.parse_content_type(content_type_header)

        body, stop_reason = self._read_body(raw)
        decoded, decode_stop, decode_errors = self._decode_body(body, headers)
        if decode_stop:
            stop_reason = decode_stop
        text: Optional[str] = None
        if decoded:
            text, decode_errors = self._decode_text(decoded, charset)

        try:
            cookie_request = urllib.request.Request(request.url)
            jar.extract_cookies(_CookieResponse(request.url, headers), cookie_request)
        except Exception:
            pass

        tls = self._tls_metadata(sock) if scheme == "https" else None
        peer_address = self._peer_address(sock)
        location = None
        for key, value in headers:
            if key.lower() == "location":
                location = value
                break

        return FetchResponse(
            request_url=request.url,
            response_url=request.url,
            method="GET",
            status=raw.status,
            http_version=f"HTTP/{raw.version // 10}.{raw.version % 10}" if raw.version else None,
            headers=headers,
            content_type=content_type_header,
            media_type=media_type,
            charset=charset,
            body=decoded,
            text=text,
            complete=stop_reason is None,
            redirect_target=location,
            tls=tls,
            stop_reason=stop_reason,
            decoded_size=len(decoded),
            decode_errors=decode_errors,
            peer_address=peer_address,
        )

    def _read_body(self, raw: http.client.HTTPResponse) -> Tuple[bytes, Optional[str]]:
        """Streamed read with a hard cap on the received (still encoded) bytes."""
        limit = self.policy.max_artifact_size
        chunks: List[bytes] = []
        received = 0
        stop_reason: Optional[str] = None
        try:
            while True:
                chunk = raw.read(CHUNK_SIZE)
                if not chunk:
                    break
                received += len(chunk)
                if received > limit:
                    chunks.append(chunk[: max(0, limit - (received - len(chunk)))])
                    stop_reason = "max-size"
                    break
                chunks.append(chunk)
        except (socket.timeout, TimeoutError):
            stop_reason = "read-timeout"
        except (OSError, http.client.HTTPException):
            stop_reason = "connection-error"
        if stop_reason is None:
            # http.client returns a short body silently on early close;
            # only an explicit remaining-byte check reveals truncation.
            remaining = getattr(raw, "length", None)
            if isinstance(remaining, int) and remaining > 0:
                stop_reason = "incomplete-body"
        return b"".join(chunks), stop_reason

    def _decode_body(self, body: bytes, headers: List[Tuple[str, str]]) -> Tuple[bytes, Optional[str], int]:
        """Decompress Content-Encoding with a strict decoded-size cap
        (never unpack an unbounded payload)."""
        encoding = ""
        for key, value in headers:
            if key.lower() == "content-encoding":
                encoding = value.strip().lower()
        if not body:
            return b"", None, 0
        try:
            if encoding == "gzip" or encoding == "x-gzip":
                return self._decompress_gzip(body)
            if encoding == "deflate":
                return self._decompress_deflate(body)
            if encoding in ("br", "zstd"):
                # Advertised only when the module is importable.
                module = _optional_module("brotli" if encoding == "br" else "zstd" if _optional_module("zstd") else "zstandard")
                if module is None:
                    return body, "unsupported-encoding", 0
                if encoding == "br":
                    data = module.decompress(body)
                else:
                    data = module.ZstdDecompressor().decompress(body, max_output_size=self.policy.max_artifact_size + 1)
                return self._cap_decoded(data)
            return body, None, 0
        except Exception:
            return body, "decode-error", 1

    def _decompress_gzip(self, body: bytes) -> Tuple[bytes, Optional[str], int]:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        return self._decompress_stream(decompressor, body)

    def _decompress_deflate(self, body: bytes) -> Tuple[bytes, Optional[str], int]:
        try:
            return self._decompress_stream(zlib.decompressobj(), body)
        except zlib.error:
            return self._decompress_stream(zlib.decompressobj(-zlib.MAX_WBITS), body)

    def _decompress_stream(self, decompressor: zlib._Decompress, body: bytes) -> Tuple[bytes, Optional[str], int]:
        out: List[bytes] = []
        size = 0
        limit = self.policy.max_artifact_size
        data = decompressor.decompress(body, limit + 1)
        out.append(data)
        size += len(data)
        if size > limit:
            return b"".join(out)[:limit], "max-size", 0
        while not decompressor.eof:
            data = decompressor.flush(limit + 1)
            if not data:
                break
            out.append(data)
            size += len(data)
            if size > limit:
                return b"".join(out)[:limit], "max-size", 0
        return b"".join(out), None, 0

    def _cap_decoded(self, data: bytes) -> Tuple[bytes, Optional[str], int]:
        limit = self.policy.max_artifact_size
        if len(data) > limit:
            return data[:limit], "max-size", 0
        return data, None, 0

    def _decode_text(self, body: bytes, charset: Optional[str]) -> Tuple[str, int]:
        candidates = []
        if charset:
            candidates.append(charset)
        candidates.append("utf-8")
        candidates.append("latin-1")
        for index, name in enumerate(candidates):
            try:
                return body.decode(name), 0
            except (LookupError, UnicodeDecodeError):
                continue
        return body.decode("utf-8", errors="replace"), 1

    def _peer_address(self, sock) -> Optional[str]:
        """Actual remote IP this single hop connected to.

        Snapshotted together with the TLS metadata, immediately after the
        response is read: on some Python versions the socket is detached
        for will-close responses. Best effort; never costs the response.
        """
        if sock is None:
            return None
        try:
            peer = sock.getpeername()
        except Exception:
            return None
        if not peer:
            return None
        address = peer[0] if isinstance(peer, (tuple, list)) and peer else None
        if not isinstance(address, str) or not address:
            return None
        try:
            return str(ipaddress.ip_address(address))
        except ValueError:
            return None

    def _tls_metadata(self, sock) -> Optional[Dict[str, str]]:
        """Best-effort TLS facts; a failure here never costs the response.

        On some Python versions the connection socket is detached for
        will-close responses; metadata is then simply unavailable.
        """
        if sock is None:
            return None
        try:
            metadata: Dict[str, str] = {}
            try:
                version = sock.version()
                if version:
                    metadata["tls-version"] = str(version)
            except Exception:
                pass
            try:
                cipher = sock.cipher()
                if cipher:
                    metadata["cipher"] = str(cipher[0])
            except Exception:
                pass
            try:
                alpn = sock.selected_alpn_protocol()
                if alpn:
                    metadata["alpn"] = str(alpn)
            except Exception:
                pass
            try:
                der = sock.getpeercert(binary_form=True)
                if der:
                    import hashlib

                    metadata["fingerprint-sha256"] = hashlib.sha256(der).hexdigest()
            except Exception:
                pass
            return metadata or None
        except Exception:
            return None

    # -------------------------------------------------------------- headers

    def _detect_accept_encoding(self) -> str:
        algorithms = ["gzip", "deflate"]
        if _optional_module("brotli") is not None:
            algorithms.append("br")
        if _optional_module("zstd") is not None or _optional_module("zstandard") is not None:
            algorithms.append("zstd")
        return ", ".join(algorithms)

    def build_request_headers(
        self,
        request: FetchRequest,
        jar: Optional[http.cookiejar.CookieJar] = None,
    ) -> Dict[str, str]:
        """Central, honest header formation.

        Navigation vs artifact requests differ in Accept and Referer rules.
        The client is not a browser: no Sec-Fetch-*, no User-Agent Client
        Hints, no fingerprint imitation — we never claim capabilities the
        client does not have.
        """
        headers: Dict[str, str] = {
            "User-Agent": self.policy.user_agent,
            "Accept-Encoding": self._accept_encoding,
        }
        headers["Accept"] = classification.MEDIA_BY_KIND.get(
            request.resource_kind, "*/*"
        )
        referer = self._referer_for(request)
        if referer:
            headers["Referer"] = referer
        if request.host_header:
            headers["Host"] = request.host_header
        if jar is not None:
            cookie_request = urllib.request.Request(request.url)
            try:
                jar.add_cookie_header(cookie_request)
                cookie_value = cookie_request.get_header("Cookie")
                if cookie_value:
                    headers["Cookie"] = cookie_value
            except Exception:
                pass
        return headers

    def _referer_for(self, request: FetchRequest) -> Optional[str]:
        """Referer reflects the permitted source only.

        Same-origin: the source URL, with the query string stripped for
        artifact requests so secret parameters of the source page are never
        leaked. Cross-origin: the bare origin (scheme://host[:port]) — the
        standard strict-origin-when-cross-origin behaviour; path and query
        never travel to a third party. Redirect hops pass the previous hop
        URL as the referer, so this rule applies to every hop of a chain.
        """
        if not request.referer:
            return None
        referer_parts = urllib.parse.urlsplit(request.referer)
        referer_host = normalization.normalize_host(referer_parts.hostname)
        target_parts = urllib.parse.urlsplit(request.url)
        target_host = normalization.normalize_host(target_parts.hostname)
        if not referer_host or not target_host:
            return None
        referer_origin = (referer_parts.scheme.lower(), referer_host, referer_parts.port)
        target_origin = (target_parts.scheme.lower(), target_host, target_parts.port)
        if referer_origin != target_origin:
            netloc = referer_parts.netloc
            return f"{referer_parts.scheme.lower()}://{netloc}"
        if request.purpose == "artifact":
            return normalization.strip_query(request.referer)
        return request.referer

    # -------------------------------------------------------------- cookies

    def _cookie_jar_for(self, scheme: str, host: str, port: int) -> http.cookiejar.CookieJar:
        """One independent jar per origin: cookies never travel across
        origins and are never written to diagnostics."""
        key = (scheme, host, port)
        jar = self._cookie_jars.get(key)
        if jar is None:
            jar = http.cookiejar.CookieJar()
            self._cookie_jars[key] = jar
        return jar

    def _sanitize_error(self, exc: Exception) -> str:
        message = f"{type(exc).__name__}: {exc}"
        return message[:200]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection dialed to a verified address.

    The TCP connection goes to ``connect_address`` (the scope-verified IP),
    while TLS SNI and certificate verification keep using the URL hostname.
    This closes the residual DNS-rebinding race of connecting by name: the
    handshake cannot end up on an address the scope guard never approved.
    """

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
        connect_address: str,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._connect_address = (connect_address or "").strip()

    def connect(self) -> None:
        if self._tunnel_host or not self._connect_address:
            # No verified address (or a proxy tunnel): fall back to the
            # standard behaviour, which resolves self.host by name.
            super().connect()
        else:
            self.sock = socket.create_connection(
                (self._connect_address, self.port),
                timeout=self.timeout,
                source_address=self.source_address,
            )
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Certificate verification and SNI always use the hostname.
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _CookieResponse:
    """Minimal urllib-style response adapter for CookieJar.extract_cookies."""

    def __init__(self, url: str, headers: List[Tuple[str, str]]):
        self._url = url
        self._message = email_message_from_headers(headers)

    def info(self):
        return self._message

    def get_full_url(self) -> str:
        return self._url


def email_message_from_headers(headers: List[Tuple[str, str]]):
    from email.message import Message

    message = Message()
    for key, value in headers:
        message[key] = value
    return message
