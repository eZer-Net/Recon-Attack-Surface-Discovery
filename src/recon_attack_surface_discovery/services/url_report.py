"""Presentation/export-only selection of already observed HTTP URLs.

No network requests and no mutation of discovery or Dashboard data. The
bounded observation catalog can retain the first sighting rather than the
later response, so consult the existing HTTP journal for exact, query-free
URL matches. Redacted queries cannot safely be joined to other variants.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from recon_attack_surface_discovery.infrastructure.run_journal import public_url
from recon_attack_surface_discovery.web_discovery.normalization import canonical_url

URL_KINDS = {'navigation-url', 'api-reference', 'websocket-reference'}
EXCLUDED_HTTP_CODES = frozenset({404})
STATUS = re.compile(r'^(?:http-|redirect-hop:|final:)([1-5][0-9]{2})(?:;incomplete)?$')


def _http_url(value):
    if not isinstance(value, str):
        return None
    try:
        url = canonical_url(value)
        return url if url and urlsplit(url).scheme in ('http', 'https') else None
    except (ValueError, UnicodeError):
        return None


def _journal_statuses(path):
    """Only a status on the actual request URL, not its redirect target."""
    result = {}
    if path is None or not path.is_file():
        return result
    with path.open(encoding='utf-8') as handle:
        for line in handle:
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    continue
                url = _http_url(row.get('url'))
                status = row.get('status')
                # The journal replaces every query with REDACTED. Never
                # equate two different query variants using that projection.
                if url and not urlsplit(url).query and type(status) is int and 100 <= status <= 599:
                    result.setdefault(url, set()).add(status)
            except (ValueError, UnicodeError):
                continue
    return result


def build_url_report(report, status_codes, exchanges_path: Path | None = None):
    """Return a separate, status-filtered catalog of HTTP URL observations."""
    allowed = None if status_codes is None else set(status_codes)
    observations = report.get('web-observations', {}).get('observations', [])
    osint = report.get('theharvester-url-observations', [])
    raw = set()
    candidates = {}
    for row, from_osint in [(r, False) for r in observations] + [(r, True) for r in osint]:
        if not isinstance(row, dict) or row.get('scope-status') != 'in-scope':
            continue
        if not from_osint and row.get('kind') not in URL_KINDS:
            continue
        value = row.get('value')
        if not isinstance(value, str) or not value:
            continue
        raw.add(value)
        url = _http_url(value)
        if not url:
            continue
        item = candidates.setdefault(url, {'statuses': set(), 'evidence': set()})
        match = STATUS.fullmatch(str(row.get('validation-status', '')))
        if match and not from_osint:
            item['statuses'].add(int(match[1]))
            item['evidence'].add('web-observation')
    # The request journal is authoritative for a URL without a query. An
    # observation of a redirect's final response must not overwrite the
    # status of its original request. Without a journal, use only explicit
    # response evidence already present in the observation catalog.
    journal_available = exchanges_path is not None and exchanges_path.is_file()
    recorded = _journal_statuses(exchanges_path)
    selected = {}
    checked = 0
    for url, item in candidates.items():
        if journal_available and not urlsplit(url).query:
            item['statuses'] = recorded.get(url, set())
            item['evidence'] = {'http-exchanges'} if item['statuses'] else set()
        if item['statuses']:
            checked += 1
        matching = {s for s in item['statuses']
                    if s not in EXCLUDED_HTTP_CODES and (allowed is None or s in allowed)}
        if not matching:
            continue
        # Publish only the safe public representation; query values are not
        # disclosed. The status describes the recorded request, not a new test.
        display = public_url(url)
        entry = selected.setdefault(display, {'url': display, 'status-codes': set(), 'evidence': set(),
                                             'query-redacted': bool(urlsplit(url).query)})
        entry['status-codes'].update(matching)
        entry['evidence'].update(item['evidence'])
    urls = [{**item, 'status-codes': sorted(item['status-codes']), 'evidence': sorted(item['evidence'])}
            for _, item in sorted(selected.items())]
    return {'http-status-filter': 'all' if allowed is None else sorted(allowed),
            'excluded-http-status-codes': sorted(EXCLUDED_HTTP_CODES),
            'observed-url-references': len(raw), 'http-url-candidates': len(candidates),
            'http-urls-with-recorded-status': checked, 'matching-url-total': len(urls),
            'urls': urls, 'catalog-truncated': bool(report.get('web-observations', {}).get('truncated'))}


# Neutral file-format buckets for aggregate diagnostic reporting. They are
# deliberately not a target-priority list and never affect network activity.
_FORMATS = frozenset({"html", "htm", "xhtml", "js", "mjs", "cjs", "css", "json",
                      "xml", "map", "txt", "log", "csv", "pdf", "png", "jpg",
                      "jpeg", "svg", "gif", "webp", "ico", "woff", "woff2"})


def build_http_summary(exchanges_path: Path) -> dict:
    """Summarize existing HTTP journal exchanges, independently of export filters.

    Counts are exchanges, not unique URLs. HTTP 404 is omitted from the
    distributions, but remains in the source journal. No paths, query values, raw headers,
    contents or inferred response codes are emitted. No requests are made.
    """
    statuses = Counter()
    formats = Counter()
    by_format = {}
    rows = invalid = no_response = unknown_format = excluded = 0
    state = "complete"
    try:
        with exchanges_path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    invalid += 1
                    continue
                if not isinstance(row, dict):
                    invalid += 1
                    continue
                rows += 1
                status = row.get("status")
                if type(status) is not int or not 100 <= status <= 599:
                    no_response += 1
                    continue
                if status in EXCLUDED_HTTP_CODES:
                    excluded += 1
                    continue
                code = str(status)
                statuses[code] += 1
                url = _http_url(row.get("url"))
                if url is None:
                    bucket = "invalid-url"
                    unknown_format += 1
                else:
                    leaf = urlsplit(url).path.rsplit("/", 1)[-1]
                    suffix = leaf.rsplit(".", 1)[-1].lower() if "." in leaf and not leaf.endswith(".") else ""
                    bucket = suffix if suffix in _FORMATS else ("other" if suffix else "no-extension")
                formats[bucket] += 1
                by_format.setdefault(bucket, Counter())[code] += 1
    except FileNotFoundError:
        state = "journal-missing"
    except OSError:
        state = "journal-read-error"
    if state == "complete" and invalid:
        state = "partial-invalid-records"
    return {
        "schema-version": 2, "source-state": state, "count-unit": "recorded-exchanges",
        "status-filter": "not-applied", "records-read": rows, "invalid-records": invalid,
        "with-http-response": sum(statuses.values()) + excluded,
        "included-http-responses": sum(statuses.values()),
        "excluded-http-status-codes": sorted(EXCLUDED_HTTP_CODES),
        "excluded-http-responses": excluded, "without-valid-http-status": no_response,
        "invalid-url-with-response": unknown_format,
        "by-status": dict(sorted(statuses.items())),
        "by-format": dict(sorted(formats.items())),
        "by-format-and-status": {k: dict(sorted(v.items())) for k, v in sorted(by_format.items())},
    }
