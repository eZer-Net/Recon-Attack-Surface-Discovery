"""Canonical URL and host handling for Web Discovery.

Central place for: absolute/relative resolution, scheme/host normalization,
default-port removal, fragment removal for fetching, credential rejection,
tracking-parameter stripping for dedup keys, and report-safe URL redaction.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import List, Optional

ALLOWED_FETCH_SCHEMES = {"http", "https"}
KNOWN_SCHEMES = {"http", "https", "ws", "wss"}
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}

# Tracking parameters are removed for dedup identity only; the stored
# observation keeps the original URL.
TRACKING_PARAM_RE = re.compile(
    r"^(utm_[a-z0-9_]+|fbclid|gclid|dclid|msclkid|mc_[a-z]+|igshid|_ga|_gl|ref|ref_src|ref_url|spm|scm)$",
    re.IGNORECASE,
)

SENSITIVE_PARAM_RE = re.compile(
    r"(token|key|secret|password|passwd|pwd|session|sess|sid|auth|credential|sig|signature|nonce|api[-_]?key)",
    re.IGNORECASE,
)

IPV6_BRACKET_RE = re.compile(r"^\[(.+)\]$")


def normalize_host(raw_host: Optional[str]) -> str:
    """Lowercase, strip trailing dot and IPv6 brackets."""
    host = (raw_host or "").strip().lower().rstrip(".")
    bracket = IPV6_BRACKET_RE.match(host)
    if bracket:
        host = bracket.group(1)
    return host


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def canonical_url(raw_url: str, base: Optional[str] = None) -> Optional[str]:
    """Resolve and canonicalize a URL for network use.

    Returns None for URLs that must never be fetched: unknown schemes,
    embedded credentials, unparseable values. Fragments are removed (they
    never reach the network), the default port is dropped, scheme and host
    are lowercased. Relative references resolve against ``base``.
    """
    if not raw_url:
        return None
    value = str(raw_url).strip()
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if value.startswith("//"):
        value = "https:" + value if (base or "").startswith("https") else "http:" + value
    try:
        parsed = urllib.parse.urlsplit(value, scheme="")
        if not parsed.scheme:
            if base:
                resolved = urllib.parse.urljoin(base, value)
                parsed = urllib.parse.urlsplit(resolved)
            else:
                return None
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in KNOWN_SCHEMES:
        return None
    host = normalize_host(parsed.hostname)
    if not host:
        return None
    if parsed.username or parsed.password:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    default_port = DEFAULT_PORTS.get(scheme)
    if port is not None and port == default_port:
        port = None
    netloc = f"[{host}]" if ":" in host and not IPV6_BRACKET_RE.match(host) else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path or ("/" if scheme in ALLOWED_FETCH_SCHEMES else parsed.path)
    # RFC 3986 request-target: encode non-ASCII and spaces exactly once;
    # keep existing percent escapes and reserved delimiters unchanged.
    try:
        path = urllib.parse.quote(path, safe="/%:@!$&'()*+,;=-._~[]{}")
        query = urllib.parse.quote(parsed.query, safe="/%?:@!$&'()*+,;=-._~[]{}")
    except UnicodeError:
        return None
    # Fragments never participate in network fetches.
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def dedup_key(raw_url: str, base: Optional[str] = None) -> Optional[str]:
    """Canonical URL with tracking parameters removed — the fetch identity.

    Distinct functional URLs with the same path are NOT merged: only known
    tracking parameters are dropped.
    """
    canonical = canonical_url(raw_url, base)
    if canonical is None:
        return None
    parts = urllib.parse.urlsplit(canonical)
    if not parts.query:
        return canonical
    kept: List[str] = []
    for pair in parts.query.split("&"):
        name = pair.split("=", 1)[0]
        if name and TRACKING_PARAM_RE.match(name):
            continue
        kept.append(pair)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(kept), ""))


def report_safe_url(raw_url: Optional[str]) -> Optional[str]:
    """Redact sensitive query values before persisting an observation."""
    if not raw_url:
        return None
    try:
        parts = urllib.parse.urlsplit(raw_url)
    except ValueError:
        # Unparseable input (e.g. malformed IPv6 literal): nothing to
        # redact, keep the original text rather than raising.
        return raw_url
    if not parts.query:
        return raw_url
    kept: List[str] = []
    changed = False
    for pair in parts.query.split("&"):
        name, _, value = pair.partition("=")
        if value and SENSITIVE_PARAM_RE.search(urllib.parse.unquote_plus(name)):
            kept.append(f"{name}=REDACTED")
            changed = True
        else:
            kept.append(pair)
    if not changed:
        return raw_url
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(kept), ""))


def dedup_identity(value: str) -> str:
    """Case-insensitive identity for deduplication that keeps URL paths
    case-sensitive.

    Scheme and host are case-insensitive per RFC 3986; the path and query
    are case-sensitive on most servers (/Admin and /admin are different
    resources). Hosts, IPs and bare paths fall back to plain lowercasing.
    """
    text = str(value).strip()
    lowered = text.lower()
    if not lowered.startswith(("http://", "https://", "ws://", "wss://")):
        return lowered
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return lowered
    host = normalize_host(parts.hostname)
    if not host:
        return lowered
    netloc = host
    if ":" in host and not IPV6_BRACKET_RE.match(host):
        netloc = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        # Out-of-range port: parts.port raises lazily. Fall back to the
        # plain lowercase identity so deduplication never crashes on a
        # malformed URL extracted from page content.
        return lowered
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))


def url_origin(url: str) -> Optional[str]:
    canonical = canonical_url(url)
    if canonical is None:
        return None
    parts = urllib.parse.urlsplit(canonical)
    return f"{parts.scheme}://{parts.netloc}"


def url_host(url: str) -> str:
    try:
        return normalize_host(urllib.parse.urlsplit(url).hostname)
    except ValueError:
        return ""


def url_port(scheme: str, url: str) -> Optional[int]:
    try:
        return urllib.parse.urlsplit(url).port
    except ValueError:
        return None


def strip_query(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def unique(values: List[str]) -> List[str]:
    """Order-preserving deduplication (case-sensitive)."""
    seen: set[str] = set()
    result: List[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def normalize_json_key_like(key: str) -> str:
    """snake/kebab/camel -> snake, matching host-ish key detection."""
    value = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    return value
