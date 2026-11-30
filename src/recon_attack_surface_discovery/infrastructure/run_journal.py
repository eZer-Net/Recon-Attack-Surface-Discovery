"""Run-local, append-only diagnostics; no console, network, or raw secrets.

Operational events, process metadata and domain artifacts have separate owners.
The original dashboard and pipeline JSON files remain the compatibility export.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

_CURRENT = ContextVar('recon_run_journal', default=None)
_URL = re.compile(r'(?i)(?:https?|wss?)://[^\s<>"\']+')
_SECRET = re.compile(r'(?i)(?:authorization|cookie|password|passwd|credential|token|secret|api[-_]?key|stderr|stdout|body|headers|raw-json|command|session-id|notes|stderr-tail)')


def public_url(value):
    """Journal URLs retain origin/path, not credentials, query or fragments."""
    try:
        u = urlsplit(value)
        if not u.hostname:
            return '[invalid URL]'
        host = u.hostname
        if ':' in host:
            host = '[' + host + ']'
        if u.port is not None:
            host += ':' + str(u.port)
        return urlunsplit((u.scheme, host, u.path, 'REDACTED' if u.query else '', ''))
    except (ValueError, UnicodeError):
        return '[invalid URL]'


def safe(value):
    if isinstance(value, dict):
        return {str(k): safe(v) for k, v in value.items() if not _SECRET.search(str(k))}
    if isinstance(value, (list, tuple)):
        return [safe(v) for v in value]
    if isinstance(value, str):
        # Retain structured data, not unbounded terminal output.
        text = _URL.sub(lambda m: public_url(m.group()), ''.join(c if c.isprintable() else '?' for c in value))
        text = re.sub(r'(?i)\b(bearer)\s+[^\s,;]+', r'\1 REDACTED', text)
        text = re.sub(r'(?i)\b(token|password|cookie|secret|authorization|api[-_]?key|sid)\s*[:=]\s*[^\s,;]+', r'\1=REDACTED', text)
        return text[:4096]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return type(value).__name__


class RunJournal:
    def __init__(self, output_path):
        self.root = Path(output_path).with_suffix('').with_name(Path(output_path).stem + '_details')
        self.stage = 'initialization'
        self.lock = threading.RLock()
        self.failures = 0
        self.sequence = 0
        self.save_web_bodies = os.environ.get('RECON_SAVE_WEB_BODIES', '').strip() == '1'
        self.blob_bytes = 0
        self.blob_limit = 128 * 1024 * 1024
        self.blobs = set()

    def append(self, path, record):
        try:
            with self.lock:
                self.sequence += 1
                self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
                dest = self.root / path
                dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                row = {'timestamp': datetime.now(timezone.utc).isoformat(), 'sequence': self.sequence, 'stage': self.stage, **safe(record)}
                with os.fdopen(os.open(dest, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), 'a', encoding='utf-8') as f:
                    f.write(json.dumps(row, ensure_ascii=True) + '\n')
        except (OSError, ValueError, TypeError, UnicodeError):
            with self.lock:
                self.failures += 1

    def event(self, kind, stage=None, **detail):
        if stage and kind == 'stage-started':
            with self.lock:
                self.stage = stage
        # Error strings can contain server-provided data. Keep the type only.
        detail = {k: (str(v).split(':', 1)[0][:80] if k in ('error', 'reason') else v) for k, v in detail.items()}
        row = {'type': kind, 'stage': stage or self.stage, 'detail': detail}
        self.append('logs/pipeline-events.jsonl', row)
        if kind == 'scope-denied':
            self.append('logs/scope.jsonl', row)
        if kind in ('tool-error', 'stage-failed', 'coverage-limited', 'run-failed', 'run-interrupted'):
            self.append('logs/errors.jsonl', row)

    def artifact(self, stage, payload):
        # Each row is a versioned stage artifact; do not write raw response bodies.
        self.append(f'artifacts/{stage}.jsonl', {'stage': stage, 'data': payload})

    def save_blob(self, response, digest):
        """Opt-in copy of already fetched successful text; never a new request.

        Content may contain application secrets; keep it local and private.
        """
        if not self.save_web_bodies or not response.body or not response.complete or not (200 <= (response.status or 0) < 300):
            return None
        media = (response.media_type or '').lower()
        if not (media.startswith('text/') or any(x in media for x in ('json', 'javascript', 'xml', 'ecmascript'))):
            return None
        name = f'artifacts/web/blobs/{digest}.bin'
        try:
            with self.lock:
                if digest in self.blobs:
                    return name
                if self.blob_bytes + len(response.body) > self.blob_limit:
                    return None
                self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
                target = self.root / name
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
                    f.write(response.body)
                self.blobs.add(digest)
                self.blob_bytes += len(response.body)
                return name
        except OSError:
            self.failures += 1
            return None

    def http(self, row):
        self.append('logs/http-exchanges.jsonl', row)
        if row.get('status') is not None:
            self.append('artifacts/web/inventory.jsonl', row)
        if row.get('stop-reason') or row.get('error-type'):
            self.append('logs/errors.jsonl', {'type': 'http', **row})


def current():
    return _CURRENT.get()


@contextmanager
def activate(output_path):
    journal = RunJournal(output_path)
    token = _CURRENT.set(journal)
    try:
        yield journal
    except Exception as exc:
        journal.event('run-failed', error=type(exc).__name__)
        raise
    finally:
        _CURRENT.reset(token)


def event(kind, stage=None, **detail):
    journal = current()
    if journal is not None:
        journal.event(kind, stage, **detail)


def artifact(stage, payload):
    journal = current()
    if journal is not None:
        journal.artifact(stage, payload)


def command(args, label, returncode, stdout='', stderr='', outcome='completed', started=None):
    journal = current()
    if journal is None:
        return
    # Never log full argv, environment, stdout or stderr: tool data can carry secrets.
    def meta(text):
        data = (text or '').encode('utf-8', errors='replace')
        return {'bytes': len(data), 'sha256': sha256(data).hexdigest()}
    journal.append('logs/commands.jsonl', {'tool': Path(args[0]).name if args else '', 'label': str(label).split(':', 1)[0], 'exit-code': returncode, 'outcome': outcome, 'duration-seconds': round(time.monotonic() - started, 3) if started is not None else None, 'output': meta(stdout), 'error-output': meta(stderr)})


def web_exchange(request, response):
    journal = current()
    if journal is None:
        return
    digest = sha256(response.body).hexdigest() if response.status is not None else None
    blob = journal.save_blob(response, digest) if digest else None
    journal.http({'url': public_url(request.url), 'response-url': public_url(response.response_url),
                  'method': response.method, 'purpose': request.purpose, 'resource-kind': request.resource_kind,
                  'status': response.status, 'http-version': response.http_version,
                  'media-type': response.media_type, 'complete': response.complete,
                  'bytes': response.decoded_size, 'sha256': digest, 'local-path': blob,
                  'wire-attempts': response.wire_attempts,
                  'source-url': public_url(request.referer) if request.referer else None,
                  'redirect-target': public_url(urljoin(request.url, response.redirect_target)) if response.redirect_target else None,
                  'stop-reason': response.stop_reason, 'error-type': 'transport-error' if response.error else None})


def web_result(result):
    journal = current()
    if journal is None:
        return
    # These are already produced by the existing parser; logging does not
    # create candidates, requests, or additional evidence.
    for row in result.serialized_observations.get('observations', []):
        journal.append('artifacts/web/references.jsonl', row)
    for page in result.page_summaries:
        if hasattr(page, '__dataclass_fields__'):
            journal.append('artifacts/web/pages.jsonl', asdict(page))
    journal.append('artifacts/web/coverage.jsonl', {'stats': result.stats, 'limits': result.coverage_limits, 'errors': result.errors})
