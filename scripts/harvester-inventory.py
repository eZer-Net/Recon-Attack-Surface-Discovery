#!/usr/bin/env python3
"""Read-only local evidence collection; never launches theHarvester or its Python."""
from pathlib import Path
from email.parser import BytesHeaderParser
import base64
import csv
import hashlib
import json
import re


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def playwright_integrity(repo):
    """Compare local Playwright files to local wheel RECORD, without importing them.

    RECORD is not a trusted reference by itself. Matching it is not proof of safety.
    """
    results = []
    for site in sorted((repo / '.venv').glob('lib/python*/site-packages')):
        driver = site / 'playwright/driver/node'
        records = sorted(site.glob('playwright-*.dist-info/RECORD'))
        item = {'site_packages': str(site), 'driver': {'status': 'missing'},
                'records': [], 'note': 'Local consistency only; not malware clearance.'}
        try:
            if driver.is_file():
                item['driver'] = {'sha256': sha256(driver), 'size': driver.stat().st_size,
                                  'resolved_path': str(driver.resolve()), 'status': 'present'}
        except OSError as exc:
            item['driver'] = {'status': 'unreadable', 'error': type(exc).__name__}
        for record in records:
            result = {'record': str(record), 'checked': 0, 'unhashed': 0,
                      'issues': [], 'driver_verified': False}
            try:
                result['record_sha256'] = sha256(record)
                with record.open(newline='', encoding='utf-8') as stream:
                    for row in csv.reader(stream):
                        if len(row) != 3:
                            result['issues'].append({'status': 'invalid_record_row'})
                            continue
                        relative, expected, size = row
                        # Restrict reads to Playwright package files within site-packages.
                        if not relative.startswith('playwright/'):
                            continue
                        path = site / relative
                        if not path.resolve().is_relative_to((site / 'playwright').resolve()):
                            result['issues'].append({'file': relative, 'status': 'outside_package'})
                            continue
                        if not expected:
                            result['unhashed'] += 1
                            continue
                        if not expected.startswith('sha256='):
                            result['issues'].append({'file': relative, 'status': 'unsupported_hash'})
                            continue
                        try:
                            actual = base64.urlsafe_b64encode(bytes.fromhex(sha256(path))).decode().rstrip('=')
                            if actual != expected[7:] or (size and str(path.stat().st_size) != size):
                                result['issues'].append({'file': relative, 'status': 'mismatch'})
                            else:
                                result['checked'] += 1
                                if relative == 'playwright/driver/node':
                                    result['driver_verified'] = True
                        except OSError as exc:
                            result['issues'].append({'file': relative, 'status': 'missing_or_unreadable', 'error': type(exc).__name__})
            except (OSError, UnicodeError, csv.Error) as exc:
                result['issues'].append({'status': 'record_unreadable', 'error': type(exc).__name__})
            item['records'].append(result)
        results.append(item)
    return results


def inventory(repo):
    repo = Path(repo)
    git = repo / '.git'
    commit = None
    try:
        head = (git / 'HEAD').read_text().strip()
        if head.startswith('ref: refs/'):
            ref = head[5:]
            if '..' not in ref.split('/'):
                refpath = git / ref
                if refpath.is_file():
                    head = refpath.read_text().strip()
                elif (git / 'packed-refs').is_file():
                    for line in (git / 'packed-refs').read_text().splitlines():
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == ref:
                            head = parts[0]
                            break
        if re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', head):
            commit = head
    except OSError:
        pass
    files = {}
    for relative in ('pyproject.toml', 'uv.lock', '.venv/pyvenv.cfg', '.venv/bin/theHarvester', '.venv/bin/theharvester', '.venv/bin/python'):
        path = repo / relative
        try:
            files[relative] = {'sha256': sha256(path), 'resolved_path': str(path.resolve())} if path.is_file() else {'status': 'missing'}
        except OSError as exc:
            files[relative] = {'status': 'unreadable', 'error': type(exc).__name__}
    packages = []
    for metadata in sorted((repo / '.venv').glob('lib/python*/site-packages/*.dist-info/METADATA')):
        try:
            # Only read package metadata headers; never import installed packages.
            with metadata.open('rb') as stream:
                headers = BytesHeaderParser().parsebytes(stream.read(65536))
            packages.append({'name': headers.get('Name'), 'version': headers.get('Version')})
        except OSError:
            continue
    return {'repository': 'https://github.com/laramies/theHarvester', 'local_commit_unverified': commit, 'files': files, 'packages': packages, 'playwright_integrity': playwright_integrity(repo), 'note': 'Local inventory only; does not authenticate files or identify the detection.'}


if __name__ == '__main__':
    print(json.dumps(inventory(Path(__file__).resolve().parents[1] / 'bin' / 'theHarvester'), indent=2))
