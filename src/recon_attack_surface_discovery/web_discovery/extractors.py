"""Static address extraction from pages and artifacts.

Everything here is pure parsing: no code execution, no API replay, no
form submission. Every extractor returns plain dicts of candidate values
with the element/context they came from so the navigation layer can attach
provenance.
"""
from __future__ import annotations

import ipaddress
import json
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

from recon_attack_surface_discovery.web_discovery import classification, normalization

# ------------------------------------------------------------------ HTML


class _PageParser(HTMLParser):
    """Structural HTML walker: links, resources, embedded code, forms."""

    NAV_TAGS = {"a": "href", "area": "href"}
    EMBED_TAG = {"iframe": "src"}
    SCRIPT_TAG = {"script": "src"}
    RESOURCE_TAGS = {"img": "src", "source": "src"}

    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.base_url: Optional[str] = None
        self.navigation: List[Dict[str, Any]] = []
        self.artifacts: List[Dict[str, Any]] = []
        self.resources: List[Dict[str, Any]] = []
        self.inline_scripts: List[str] = []
        self.jsonld_blocks: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self.meta_refresh: Optional[str] = None
        self._script_capture: Optional[str] = None
        self._script_buffer: List[str] = []
        self._jsonld_capture = False

    # -- helpers -----------------------------------------------------

    def _resolve(self, raw: Optional[str]) -> Optional[str]:
        if not raw:
            return None
        raw = raw.strip()
        if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            return None
        base = self.base_url or self.page_url
        return normalization.canonical_url(raw, base)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attributes = {key.lower(): (value or "") for key, value in attrs}

        if tag == "base" and attributes.get("href") and self.base_url is None:
            self.base_url = self._resolve(attributes.get("href"))
            return

        if tag == "meta":
            equiv = attributes.get("http-equiv", "").strip().lower()
            if equiv == "refresh":
                self.meta_refresh = attributes.get("content")
            return

        if tag == "form":
            action = self._resolve(attributes.get("action") or self.page_url)
            if action:
                self.forms.append({
                    "action": action,
                    "method": (attributes.get("method") or "get").strip().lower(),
                })
            return

        if tag == "script":
            script_type = attributes.get("type", "").strip().lower()
            source = attributes.get("src")
            if source:
                resolved = self._resolve(source)
                if resolved:
                    kind = "jsonld" if script_type in ("application/ld+json",) else "script"
                    self.artifacts.append({"url": resolved, "kind": kind, "element": "script[src]"})
            elif script_type in ("application/ld+json",):
                self._jsonld_capture = True
                self._script_buffer = []
            elif script_type in ("", "text/javascript", "module", "application/javascript"):
                self._script_capture = "js"
                self._script_buffer = []
            return

        if tag == "link":
            rel = attributes.get("rel", "").strip().lower()
            href = self._resolve(attributes.get("href"))
            if not href:
                return
            if rel in ("stylesheet",):
                self.artifacts.append({"url": href, "kind": "stylesheet", "element": "link[rel=stylesheet]"})
            elif rel in ("alternate",) and "xml" in attributes.get("type", "").lower():
                self.artifacts.append({"url": href, "kind": "xml", "element": "link[rel=alternate]"})
            elif rel in ("preload", "prefetch", "modulepreload") and classification.kind_from_extension(href) in (
                classification.ResourceKind.SCRIPT,
                classification.ResourceKind.STYLESHEET,
            ):
                self.artifacts.append({"url": href, "kind": classification.kind_from_extension(href), "element": f"link[rel={rel}]"})
            else:
                self.resources.append({"url": href, "element": f"link[rel={rel}]"})
            return

        if tag in self.NAV_TAGS:
            resolved = self._resolve(attributes.get(self.NAV_TAGS[tag]))
            if resolved:
                self.navigation.append({"url": resolved, "element": f"{tag}[href]"})
            return

        if tag in self.EMBED_TAG:
            resolved = self._resolve(attributes.get(self.EMBED_TAG[tag]))
            if resolved:
                self.navigation.append({"url": resolved, "element": "iframe[src]"})
            return

        if tag in self.RESOURCE_TAGS:
            resolved = self._resolve(attributes.get(self.RESOURCE_TAGS[tag]))
            if resolved:
                self.resources.append({"url": resolved, "element": f"{tag}[src]"})
            return

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script":
            if self._jsonld_capture:
                self.jsonld_blocks.append("".join(self._script_buffer))
                self._jsonld_capture = False
            elif self._script_capture == "js":
                text = "".join(self._script_buffer)
                if text.strip():
                    self.inline_scripts.append(text)
                self._script_capture = None

    def handle_data(self, data: str) -> None:
        if self._jsonld_capture or self._script_capture == "js":
            self._script_buffer.append(data)


def extract_html(html_text: str, page_url: str) -> Dict[str, Any]:
    """Parse one HTML document into navigational links, artifacts,
    resource references, embedded scripts, JSON-LD and declared forms."""
    parser = _PageParser(page_url)
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass
    return {
        "navigation": parser.navigation,
        "artifacts": parser.artifacts,
        "resources": parser.resources,
        "inline-scripts": parser.inline_scripts,
        "jsonld": parser.jsonld_blocks,
        "forms": parser.forms,
        "meta-refresh": parser.meta_refresh,
        "base-url": parser.base_url,
    }


# ------------------------------------------------------------- JavaScript

ABSOLUTE_URL_RE = re.compile(r"""https?://[^\s"'`<>\\)]+""", re.IGNORECASE)
PROTOCOL_RELATIVE_RE = re.compile(r"""["']//([A-Za-z0-9._-]+(?::\d+)?(?:/[^\s"'`<>]*)?)["']""")
QUOTED_HOST_RE = re.compile(r"""["']([A-Za-z0-9](?:[A-Za-z0-9-]*\.)+[A-Za-z]{2,24})(?::(\d{1,5}))?["']""")
# Address literals quoted in JS configuration: `"10.0.0.14"`, `"10.0.0.14:8443"`,
# `"[2001:db8::1]"`, `"[2001:db8::1]:8443"`. Validity is checked afterwards.
QUOTED_IPV4_RE = re.compile(r"""["']((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?["']""")
QUOTED_IPV6_RE = re.compile(r"""["']\[((?:[0-9A-Fa-f]{0,4}:){1,7}[0-9A-Fa-f]{0,4})\](?::(\d{1,5}))?["']""")
# Path declarations may carry queries, templates and encoded segments;
# trailing punctuation is stripped so a sentence-ending path is not mangled.
_JS_PATH_CHARS = r"A-Za-z0-9_\-.~%/:+?&=;,!$()@*#\[\]{}"
PATH_RE = re.compile(f"""["'](/[{_JS_PATH_CHARS}]{{1,500}})["']""")
RELATIVE_PATH_RE = re.compile(f"""["'](\\.{{1,2}}/[{_JS_PATH_CHARS}]{{1,500}})["']""")
SOURCEMAP_RE = re.compile(r"(?://[#@]\s*sourceMappingURL=(\S+)|/\*[#@]\s*sourceMappingURL=(\S+)\s*\*/)")
WEBSOCKET_RE = re.compile(r"""wss?://[^\s"'`<>\\)]+""", re.IGNORECASE)
PORT_SUFFIX_RE = re.compile(r"^(.*):(6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-9][0-9]{0,3})$")


def extract_javascript(text: str, source_url: str) -> Dict[str, Any]:
    """Extract explicitly present address values from JavaScript as data.

    Distinguishes full URLs, protocol-relative references, domain-like
    strings in configuration (including host:port pairs, whose port is
    preserved as a URL observation), quoted IPv4/IPv6 literals, declared
    paths (absolute, relative and query-bearing) and source map directives.
    JSON-escaped (`\\/`) URLs are unfolded before scanning. Incomplete or
    dynamic expressions are never turned into invented URLs; relative
    references are resolved against the actual document URL.
    """
    urls: List[str] = []
    hosts: List[str] = []
    ips: List[Dict[str, Any]] = []
    paths: List[str] = []
    websockets: List[str] = []
    sourcemaps: List[str] = []
    seen_url: set[str] = set()
    seen_host: set[str] = set()
    seen_path: set[str] = set()
    seen_ip: set[str] = set()

    # JSON-in-JS escapes slashes (`https:\/\/host`); unfold once for the
    # URL-family scanners.
    unfolded = text.replace("\\/", "/")

    for scanner in (text, unfolded):
        for match in ABSOLUTE_URL_RE.finditer(scanner):
            raw = match.group(0).rstrip(".,;)]}\"'`")
            canonical = normalization.canonical_url(raw)
            if not canonical:
                continue
            if canonical not in seen_url:
                seen_url.add(canonical)
                urls.append(canonical)

        for match in WEBSOCKET_RE.finditer(scanner):
            raw = match.group(0).rstrip(".,;)]}\"'`")
            if raw not in websockets:
                websockets.append(raw)

        for match in PROTOCOL_RELATIVE_RE.finditer(scanner):
            host_part = match.group(1)
            canonical = normalization.canonical_url("https://" + host_part)
            if canonical and canonical not in seen_url:
                seen_url.add(canonical)
                urls.append(canonical)

    for match in QUOTED_HOST_RE.finditer(text):
        candidate = match.group(1).lower().rstrip(".")
        port = match.group(2)
        if port:
            # The port is part of the declared address: preserve it as a
            # URL observation instead of silently dropping it.
            with_port = normalization.canonical_url(f"https://{candidate}:{port}/")
            if with_port and with_port not in seen_url:
                seen_url.add(with_port)
                urls.append(with_port)
        if candidate in seen_host:
            continue
        if classification.is_common_file_name(candidate):
            continue
        if not _looks_like_domain(candidate):
            continue
        seen_host.add(candidate)
        hosts.append(candidate)

    for pattern in (QUOTED_IPV4_RE, QUOTED_IPV6_RE):
        for match in pattern.finditer(text):
            address = match.group(1)
            port = match.group(2)
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            if _is_junk_address(address):
                continue
            if address in seen_ip:
                continue
            seen_ip.add(address)
            entry: Dict[str, Any] = {"address": address, "port": int(port) if port else None}
            if port:
                bracket = "[" if ":" in address else ""
                if bracket:
                    entry["url"] = normalization.canonical_url(f"https://[{address}]:{port}/")
                else:
                    entry["url"] = normalization.canonical_url(f"https://{address}:{port}/")
            ips.append(entry)

    for match in PATH_RE.finditer(text):
        path = match.group(1).rstrip(".,;:!?")
        if path in seen_path:
            continue
        seen_path.add(path)
        paths.append(path)

    for match in RELATIVE_PATH_RE.finditer(text):
        raw = match.group(1).rstrip(".,;:!?")
        canonical = normalization.canonical_url(raw, source_url)
        if canonical and canonical not in seen_url:
            seen_url.add(canonical)
            urls.append(canonical)

    for match in SOURCEMAP_RE.finditer(text):
        raw = match.group(1) or match.group(2)
        if raw and raw not in sourcemaps:
            sourcemaps.append(raw)

    return {
        "urls": urls,
        "hosts": hosts,
        "ips": ips,
        "paths": paths,
        "websocket": websockets,
        "sourcemaps": sourcemaps,
    }


def _is_junk_address(address: str) -> bool:
    """Loopback, unspecified, multicast, reserved and link-local literals
    are technical noise in content, not infrastructure findings."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return True
    return any((
        parsed.is_loopback,
        parsed.is_unspecified,
        parsed.is_multicast,
        parsed.is_reserved,
        parsed.is_link_local,
    ))


def _looks_like_domain(value: str) -> bool:
    if len(value) > 253:
        return False
    return re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", value) is not None


# ------------------------------------------------------------- JSON


def extract_json_payload(text: Any, source_url: str, *, max_depth: int = 6, max_nodes: int = 2000) -> Dict[str, Any]:
    """Structural JSON walk with depth/size limits.

    Collects address-shaped strings and values of host-ish keys. Template,
    test and identifier values are separated from real addresses. `text`
    may be a JSON string or an already parsed dict/list (JSON-LD from HTML
    arrives parsed); anything else counts as unparseable.
    """
    if isinstance(text, (dict, list)):
        payload = text
    elif isinstance(text, (str, bytes, bytearray)):
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return {"urls": [], "hosts": [], "excluded": {"unparseable": 1}}
    else:
        return {"urls": [], "hosts": [], "excluded": {"unparseable": 1}}

    urls: List[str] = []
    hosts: List[str] = []
    excluded: Dict[str, int] = {}
    state = {"nodes": 0}

    HOSTISH_KEYS = {
        "host", "hostname", "domain", "subdomain", "server", "endpoint",
        "endpoints", "api", "apiurl", "api_url", "baseurl", "base_url",
        "base", "origin", "cdn", "cdnurl", "cdn_url", "wsurl", "ws_url",
        "socketurl", "socket_url", "gateway", "mirror", "site", "website",
        "url", "uri", "link", "homepage", "callback", "redirect", "redirect_uri",
    }

    def record_string(value: str, key_hint: bool) -> None:
        value = value.strip()
        if not value or len(value) > 2048:
            excluded["too-long"] = excluded.get("too-long", 0) + 1
            return
        lowered = value.lower()
        if lowered.startswith(("http://", "https://", "ws://", "wss://")):
            canonical = normalization.canonical_url(value)
            if canonical:
                urls.append(canonical)
            else:
                excluded["invalid-url"] = excluded.get("invalid-url", 0) + 1
            return
        reason = classification.is_template_or_test_value(value)
        if reason:
            excluded[reason] = excluded.get(reason, 0) + 1
            return
        host_candidate = normalization.normalize_host(value)
        if key_hint and _looks_like_domain(host_candidate):
            if host_candidate not in hosts:
                hosts.append(host_candidate)
            return
        if _looks_like_domain(host_candidate) and not classification.is_common_file_name(host_candidate):
            if host_candidate not in hosts:
                hosts.append(host_candidate)
            return
        excluded["not-address"] = excluded.get("not-address", 0) + 1

    def walk(node: Any, depth: int, key_hint: bool) -> None:
        state["nodes"] += 1
        if state["nodes"] > max_nodes or depth > max_depth:
            excluded["limits"] = excluded.get("limits", 0) + 1
            return
        if isinstance(node, dict):
            for key, item in node.items():
                walk(item, depth + 1, normalization.normalize_json_key_like(str(key)) in HOSTISH_KEYS)
        elif isinstance(node, list):
            for item in node[:200]:
                walk(item, depth + 1, key_hint)
        elif isinstance(node, str):
            record_string(node, key_hint)

    walk(payload, 0, False)
    return {"urls": normalization.unique(urls), "hosts": normalization.unique(hosts), "excluded": excluded}


# ------------------------------------------------------------- CSS

CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)([^'\")]+)\1\s*\)", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"@import\s+(?:url\(\s*(['\"]?)([^'\")]+)\1\s*\)|(['\"])([^'\"]+)\3)", re.IGNORECASE)


def extract_css(text: str, css_url: str) -> Dict[str, Any]:
    """CSS references: @import targets are artifact candidates; url(...)
    values are resource references, never infrastructure assets on their
    own — but new hosts inside them are recorded as domain observations."""
    imports: List[str] = []
    resources: List[str] = []
    seen: set[str] = set()

    def resolve(raw: str) -> Optional[str]:
        raw = raw.strip()
        if not raw or raw.lower().startswith("data:"):
            return None
        return normalization.canonical_url(raw, css_url)

    for match in CSS_IMPORT_RE.finditer(text):
        raw = match.group(2) or match.group(4)
        resolved = resolve(raw)
        if resolved and resolved not in seen:
            seen.add(resolved)
            imports.append(resolved)
    for match in CSS_URL_RE.finditer(text):
        resolved = resolve(match.group(2))
        if resolved and resolved not in seen:
            seen.add(resolved)
            resources.append(resolved)
    return {"imports": imports, "resources": resources}


# ------------------------------------------------------------- source maps


def extract_source_map(text: str, map_url: str) -> Dict[str, Any]:
    """Parse a .map payload: sources and embedded sourcesContent.

    Embedded sources are analyzed locally (no HTTP), file paths are never
    resolved to the local filesystem, and contents stay within budgets.
    """
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return {"valid": False, "sources": [], "contents": [], "external": []}
    if not isinstance(payload, dict):
        return {"valid": False, "sources": [], "contents": [], "external": []}

    sources = payload.get("sources")
    contents = payload.get("sourcesContent")
    source_list: List[str] = []
    external: List[str] = []
    content_list: List[str] = []
    if isinstance(sources, list):
        for entry in sources[:2000]:
            if not isinstance(entry, str) or not entry.strip():
                continue
            value = entry.strip()
            source_list.append(value)
            lowered = value.lower()
            if lowered.startswith(("http://", "https://")):
                canonical = normalization.canonical_url(value)
                if canonical:
                    external.append(canonical)
    if isinstance(contents, list):
        for entry in contents[:2000]:
            if isinstance(entry, str) and entry.strip():
                content_list.append(entry[:512 * 1024])
    return {"valid": True, "sources": source_list, "contents": content_list, "external": normalization.unique(external)}


# ------------------------------------------------------------- robots/sitemap

ROBOTS_AGENT_RE = re.compile(r"^user-agent\s*:\s*(.*)$", re.IGNORECASE)
ROBOTS_DISALLOW_RE = re.compile(r"^disallow\s*:\s*(.*)$", re.IGNORECASE)
ROBOTS_ALLOW_RE = re.compile(r"^allow\s*:\s*(.*)$", re.IGNORECASE)
ROBOTS_SITEMAP_RE = re.compile(r"^sitemap\s*:\s*(.*)$", re.IGNORECASE)


class RobotsRules:
    """Prefix-based robots.txt matching (Allow/Disallow, longest match wins,
    wildcard `*` and trailing `$` supported). No rules for us means open."""

    def __init__(self) -> None:
        self._rules: List[Tuple[str, str]] = []  # (pattern, allow|disallow)
        self.sitemaps: List[str] = []
        self.present = False

    def allows(self, path: str) -> bool:
        if not self._rules:
            return True
        best: Tuple[int, int, str] = (-1, 0, "allow")  # (length, precedence, verdict)
        for pattern, verdict in self._rules:
            if _robots_pattern_matches(pattern, path):
                length = len(pattern.rstrip("$"))
                precedence = 1 if verdict == "allow" else 0
                if length > best[0] or (length == best[0] and precedence > best[1]):
                    best = (length, precedence, verdict)
        return best[2] == "allow"


def _robots_pattern_matches(pattern: str, path: str) -> bool:
    """robots.txt matching with `*` wildcard and `$` end anchor."""
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    regex = "^" + re.escape(pattern).replace(r"\*", ".*")
    if anchored:
        regex += "$"
    return re.match(regex, path) is not None


def parse_robots(text: str) -> RobotsRules:
    rules = RobotsRules()
    rules.present = True
    current_agents: List[str] = []
    last_was_agent = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        agent_match = ROBOTS_AGENT_RE.match(line)
        if agent_match:
            agent = agent_match.group(1).strip().lower()
            if last_was_agent and current_agents:
                current_agents.append(agent)
            else:
                current_agents = [agent]
            last_was_agent = True
            continue
        last_was_agent = False
        sitemap_match = ROBOTS_SITEMAP_RE.match(line)
        if sitemap_match:
            value = sitemap_match.group(1).strip()
            canonical = normalization.canonical_url(value)
            if canonical and canonical not in rules.sitemaps:
                rules.sitemaps.append(canonical)
            continue
        applies = "*" in current_agents or any("recon" in agent for agent in current_agents)
        disallow_match = ROBOTS_DISALLOW_RE.match(line)
        if disallow_match and applies:
            value = disallow_match.group(1).strip()
            if value:
                rules._rules.append((value, "disallow"))
            continue
        allow_match = ROBOTS_ALLOW_RE.match(line)
        if allow_match and applies:
            value = allow_match.group(1).strip()
            if value:
                rules._rules.append((value, "allow"))
    return rules


def parse_sitemap(xml_text: str) -> Dict[str, Any]:
    """Parse sitemap.xml or a sitemap index (namespace-agnostic, bounded)."""
    import xml.etree.ElementTree as ET

    empty = {"kind": None, "urls": [], "sitemaps": []}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return empty
    tag = _local_tag(root.tag)
    urls: List[str] = []
    sitemaps: List[str] = []
    if tag == "sitemapindex":
        kind = "sitemapindex"
        for element in root:
            if _local_tag(element.tag) != "sitemap":
                continue
            for child in element:
                if _local_tag(child.tag) == "loc" and (child.text or "").strip():
                    canonical = normalization.canonical_url(child.text.strip())
                    if canonical:
                        sitemaps.append(canonical)
    elif tag == "urlset":
        kind = "urlset"
        for element in root:
            if _local_tag(element.tag) != "url":
                continue
            for child in element:
                if _local_tag(child.tag) == "loc" and (child.text or "").strip():
                    canonical = normalization.canonical_url(child.text.strip())
                    if canonical:
                        urls.append(canonical)
            if len(urls) >= 5000:
                break
    else:
        return empty
    return {"kind": kind, "urls": normalization.unique(urls), "sitemaps": normalization.unique(sitemaps)}


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()
