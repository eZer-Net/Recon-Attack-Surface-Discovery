"""Content typing and observation classification.

Content type is decided by (1) the Content-Type header, (2) the URL
extension as a hint only, and (3) a safe sniff of actual bytes. An
extension is never proof: a JavaScript URL may return an HTML catch-all
page and a source map may arrive as application/octet-stream.
"""
from __future__ import annotations

import re
from typing import Optional, Tuple

# Observation kinds (report contract §9.2), slugified.
KIND_DOMAIN = "domain"
KIND_SUBDOMAIN = "subdomain"
KIND_IP = "ip-address"
KIND_NAVIGATION_URL = "navigation-url"
KIND_API_REFERENCE = "api-reference"
KIND_SCRIPT = "script"
KIND_CONFIGURATION = "configuration"
KIND_SOURCE_MAP = "source-map"
KIND_STATIC_RESOURCE = "static-resource"
KIND_WEBSOCKET = "websocket-reference"
KIND_EXTERNAL = "external-reference"
KIND_UNKNOWN = "unknown"


class ResourceKind:
    """Fetch-time resource classes; drives headers and parsing strategy."""

    PAGE = "page"
    SCRIPT = "script"
    STYLESHEET = "stylesheet"
    JSON = "json"
    CONFIG = "config"
    SOURCEMAP = "sourcemap"
    XML = "xml"
    STATIC = "static"
    UNKNOWN = "unknown"


MEDIA_BY_KIND = {
    ResourceKind.PAGE: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ResourceKind.SCRIPT: "*/*",
    ResourceKind.STYLESHEET: "text/css,*/*;q=0.5",
    ResourceKind.JSON: "application/json,*/*;q=0.5",
    ResourceKind.CONFIG: "application/json,*/*;q=0.5",
    ResourceKind.SOURCEMAP: "*/*",
    ResourceKind.XML: "application/xml,text/xml,*/*;q=0.5",
    ResourceKind.STATIC: "*/*",
    ResourceKind.UNKNOWN: "*/*",
}

EXTENSION_KINDS = {
    "html": ResourceKind.PAGE,
    "htm": ResourceKind.PAGE,
    "xhtml": ResourceKind.PAGE,
    "js": ResourceKind.SCRIPT,
    "mjs": ResourceKind.SCRIPT,
    "cjs": ResourceKind.SCRIPT,
    "css": ResourceKind.STYLESHEET,
    "json": ResourceKind.JSON,
    "map": ResourceKind.SOURCEMAP,
    "xml": ResourceKind.XML,
    "txt": ResourceKind.STATIC,
    "png": ResourceKind.STATIC,
    "jpg": ResourceKind.STATIC,
    "jpeg": ResourceKind.STATIC,
    "gif": ResourceKind.STATIC,
    "svg": ResourceKind.STATIC,
    "webp": ResourceKind.STATIC,
    "avif": ResourceKind.STATIC,
    "ico": ResourceKind.STATIC,
    "woff": ResourceKind.STATIC,
    "woff2": ResourceKind.STATIC,
    "ttf": ResourceKind.STATIC,
    "eot": ResourceKind.STATIC,
    "mp4": ResourceKind.STATIC,
    "webm": ResourceKind.STATIC,
    "wasm": ResourceKind.STATIC,
    "pdf": ResourceKind.STATIC,
}

MEDIA_TYPE_KINDS = {
    "text/html": ResourceKind.PAGE,
    "application/xhtml+xml": ResourceKind.PAGE,
    "application/javascript": ResourceKind.SCRIPT,
    "text/javascript": ResourceKind.SCRIPT,
    "application/x-javascript": ResourceKind.SCRIPT,
    "module/javascript": ResourceKind.SCRIPT,
    "text/css": ResourceKind.STYLESHEET,
    "application/json": ResourceKind.JSON,
    "application/manifest+json": ResourceKind.CONFIG,
    "text/plain": ResourceKind.UNKNOWN,  # JSON may arrive as text/plain
    "application/xml": ResourceKind.XML,
    "text/xml": ResourceKind.XML,
    "application/octet-stream": ResourceKind.UNKNOWN,  # maps hide here
}

FILE_EXTENSION_RE = re.compile(
    r"\.(js|mjs|cjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|otf|mp4|webm|wasm|pdf|map|json|xml|txt|md|html?|xhtml)$",
    re.IGNORECASE,
)

HEX_ID_RE = re.compile(r"^(?:[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.IGNORECASE)

TEMPLATE_MARKERS = ("{", "}", "${", "%s", "%d", "<", ">", "undefined", "changeme", "your-", "*.local", "TODO")

TEST_HOST_MARKERS = ("localhost", "127.0.0.1", "0.0.0.0", "dummy", "placeholder")

HTML_SNIFF_RE = re.compile(rb"^\s*(?:<\?xml|<!doctype\s+html|<html[\s>])", re.IGNORECASE)


def parse_content_type(header_value: Optional[str]) -> Tuple[str, Optional[str]]:
    """Split a Content-Type header into (media type, charset)."""
    if not header_value:
        return "", None
    parts = [part.strip() for part in str(header_value).split(";")]
    media = parts[0].strip().lower()
    charset = None
    for part in parts[1:]:
        name, _, value = part.partition("=")
        if name.strip().lower() == "charset":
            charset = value.strip().strip('"').strip("'") or None
    return media, charset


def kind_from_extension(url: str) -> str:
    path = url.split("?", 1)[0].split("#", 1)[0]
    extension = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    return EXTENSION_KINDS.get(extension, ResourceKind.UNKNOWN)


def decide_resource_kind(url: str, media_type: str, body: bytes = b"") -> str:
    """Combine header, extension hint and content sniff.

    The header wins when it is explicit; the extension is only a fallback;
    HTML sniffing rescues JavaScript/JSON URLs that secretly returned an
    HTML fallback page.
    """
    media, _ = parse_content_type(media_type)
    declared = MEDIA_TYPE_KINDS.get(media)
    # An HTML fallback page can arrive with a JavaScript/JSON/plain MIME
    # (catch-all routes, SPA servers). When the body clearly starts as an
    # HTML document, the content wins over such a header. XML and XHTML
    # media are exempt: documents legitimately start with <?xml.
    if declared in (ResourceKind.SCRIPT, ResourceKind.JSON, ResourceKind.CONFIG, ResourceKind.UNKNOWN) and looks_like_html(body):
        return ResourceKind.PAGE
    if declared is not None and declared != ResourceKind.UNKNOWN:
        return declared
    sniffed = looks_like_html(body)
    if sniffed:
        return ResourceKind.PAGE
    by_extension = kind_from_extension(url)
    if by_extension != ResourceKind.UNKNOWN:
        return by_extension
    if media == "application/json":
        return ResourceKind.JSON
    if media in ("text/plain", "application/octet-stream"):
        text = body[:512]
        if looks_like_source_map(text):
            return ResourceKind.SOURCEMAP
        if looks_like_json(text):
            return ResourceKind.JSON
    return ResourceKind.UNKNOWN


def looks_like_html(body: bytes) -> bool:
    return bool(HTML_SNIFF_RE.match(body[:256] if body else b""))


def looks_like_json(text: bytes) -> bool:
    head = text.lstrip()
    return head.startswith((b"{", b"["))


def looks_like_source_map(text: bytes) -> bool:
    """A source map is a JSON object carrying sources/mappings keys."""
    head = text.lstrip()
    if not head.startswith(b"{"):
        return False
    snippet = head[:4096].decode("utf-8", errors="ignore")
    return '"sources"' in snippet and ('"mappings"' in snippet or '"sourcesContent"' in snippet)


def is_template_or_test_value(value: str) -> Optional[str]:
    """Return an exclusion reason when a string is not a real address."""
    if not value:
        return "empty"
    if HEX_ID_RE.match(value):
        return "identifier-like"
    if any(marker in value for marker in TEMPLATE_MARKERS):
        return "template-value"
    lowered = value.lower()
    if any(marker in lowered for marker in TEST_HOST_MARKERS):
        return "test-value"
    return None


def is_common_file_name(value: str) -> bool:
    """`app.min.js` is a file name, not a hostname candidate."""
    return bool(FILE_EXTENSION_RE.search(value.split("?", 1)[0].split("#", 1)[0]))


def relevance(observation_kind: str, scope_status: str, in_catalog: bool) -> Tuple[bool, str]:
    """Decide whether an observation belongs to the compact report catalog.

    Returns (relevant, exclusion reason). Ordinary images, icons, fonts and
    repeated technical resources are excluded but always counted.
    """
    if observation_kind == KIND_STATIC_RESOURCE:
        return False, "ordinary-static-resource"
    if scope_status == "external" and observation_kind != KIND_NAVIGATION_URL:
        return False, "ordinary-external-resource"
    if not in_catalog:
        return False, "no-address-relevance"
    return True, ""
