"""Compact CLI pipeline view. Data only; never controls discovery or export."""
from __future__ import annotations

import re
import sys
from http import HTTPStatus
from collections import Counter
from typing import Any

from recon_attack_surface_discovery.ui.components.blocks import block_header, block_footer, content_rows, print_block
from recon_attack_surface_discovery.ui.theme import BLOCK_INDENT, Section


def safe_text(value: Any) -> str:
    # Do not allow server-controlled values to inject terminal controls.
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def counts_line(counts: dict[str, int]) -> str:
    return ' | '.join(f'{label}: {counts.get(key, 0)}' for key, label in
                      (('ip', 'IP'), ('domain', 'Domain'), ('subdomain', 'Subdomain'), ('url', 'URL')))


class QuietStageBlock:
    """Legacy stage presentation port: only retain meaningful final notices."""
    def __init__(self, view: 'CompactPipelineView', title: str):
        self.view = view
        self.title = title

    def open(self) -> None:
        pass

    def update(self, line: str) -> None:
        pass

    def close(self, final_lines=None, keep_last_progress=True) -> None:
        self.view.collect_notices(self.title, final_lines or [])

    def show_pages(self, pages) -> None:
        self.view.pages.extend(pages)


class CompactPipelineView:
    """One main block per pipeline stage; page blocks after each web pass.

    Uses the existing frame and palette, with no cursor movement or spinner.
    All data is supplied by Application or existing stage presentation ports.
    """
    def __init__(self):
        self.active = False
        self.notices: list[str] = []
        self.pages: list[Any] = []

    def begin(self, index: int, title: str, detail: str = '') -> None:
        self.active = True
        self.notices.clear()
        self.pages.clear()
        print(block_header(f'PIPELINE {index}/6 · {title}'))
        print(f'{BLOCK_INDENT}│')
        for row in content_rows([detail, 'Status : Running'] if detail else ['Status : Running']):
            print(row)
        sys.stdout.flush()

    def collect_notices(self, title: str, lines) -> None:
        label = title.split(' / ')[-1] if ' / ' in title else title.split(' · ')[-1]
        for line in lines:
            match = re.match(r'^\s*(status|errors|error|coverage|reason)\s*:\s*(.+)$', str(line), re.I)
            if not match:
                continue
            key, value = match.group(1).lower(), match.group(2).strip()
            if key == 'status' and value.lower().startswith(('skipped', 'failed', 'interrupted')):
                self.notices.append(f'{label}: {safe_text(value)}')
            elif key == 'errors' and value.isdigit() and int(value):
                self.notices.append(f'{label}: {value} errors')
            elif key == 'coverage' and value.lower() == 'limited':
                self.notices.append(f'{label}: limited coverage (see pipeline report)')
            elif key == 'reason' and self.notices and self.notices[-1].startswith(f'{label}:'):
                # Keep the short failure explanation (e.g. CT HTTP 502).
                self.notices.append(f'  Reason: {safe_text(value)[:180]}')
            elif key == 'error':
                self.notices.append(f'{label}: error (see pipeline report)')

    def block(self, title: str, lines):
        if self.active and title.startswith('PIPELINE '):
            return QuietStageBlock(self, title)
        from recon_attack_surface_discovery.ui.components.blocks import LiveBlock
        return LiveBlock(title, list(lines))

    def write(self, title: str, lines) -> None:
        if self.active and title.startswith('PIPELINE '):
            self.collect_notices(title, lines)
            return
        # The old static architecture/pipeline block duplicates the stage list.
        if title in ('RECON-ATTACK-SURFACE-DISCOVERY', 'PIPELINE'):
            return
        print_block(title, list(lines))

    def finish(self, lines=(), *, status: str = 'Completed') -> None:
        if not self.active:
            return
        print(f'{BLOCK_INDENT}│')
        for row in content_rows([*lines, *self.notices, f'Result : {status}']):
            print(row)
        print(f'{BLOCK_INDENT}│')
        print(block_footer())
        print('')
        sys.stdout.flush()
        self.active = False
        pages, self.pages = self.pages, []
        self.notices.clear()
        for page in pages:
            self.render_page(page)

    def finish_enrichment(self, ip_count, cdn, nmap, groups, scheduled) -> None:
        reasons = Counter()
        for group in groups:
            for entry in group.get('result-ports', []):
                if entry.get('status') != 'not-scanned':
                    continue
                reason = str(entry.get('reason', ''))
                if reason.startswith(('cdn detected', 'cloud detected', 'waf detected')):
                    label = 'CDN / cloud / WAF protection'
                elif reason == 'cdncheck-unavailable':
                    label = 'Provider check failed or unavailable'
                else:
                    label = 'Other eligibility restrictions'
                reasons[label] += 1
                break
        matched = sum(any(isinstance(r, dict) and r.get('type') in ('cdn', 'cloud', 'waf')
                          for r in group.get('result-cdncheck', [])) for group in groups)
        skipped = ip_count - scheduled
        lines = [f'IP groups : {ip_count}', '',
                 Section('CDNCHECK — SHARED INFRASTRUCTURE'),
                 'Checks for known CDN, cloud and web protection providers.',
                 f'IP checks completed : {cdn["done"]} of {cdn["total"]}',
                 f'Provider matches : {matched}',
                 f'Checks unavailable : {sum(not g.get("result-cdncheck") or any(isinstance(r, dict) and r.get("status") == "error" for r in g.get("result-cdncheck", [])) for g in groups)}',
                 'No match does not prove that an IP is company-owned.', '',
                 Section('NMAP — PORT AND SERVICE CHECK'),
                 'Checks IPs without CDN/cloud/WAF provider matches; a failed or missing provider check is skipped.',
                 f'Eligible IPs : {scheduled} of {ip_count}',
                 f'Port scans completed : {nmap["done"]} of {scheduled}' if scheduled else 'Port scans : Not performed (no eligible IPs)',
                 f'IPs not scheduled : {skipped}']
        if reasons:
            lines.extend(['Skip reasons:', *(f'  {safe_text(label)}: {count}' for label, count in sorted(reasons.items()))])
        if skipped:
            lines.append('Skipped IPs have unknown port status, not zero open ports.')
        self.finish(lines)

    def finish_report(self, payload, report, output_path, details_path=None, *, url_report=None, url_path=None, status_filter='all') -> None:
        counts = Counter(item.get('type') for item in payload.get('assets', []))
        # Count only actual Dashboard assets; the independent URL report
        # also retains response evidence and selection statistics.
        url_report = url_report or {}
        web = report.get("summary", {}).get("web-discovery", {})
        status = "Completed — partial web coverage" if web.get("error") or web.get("supplement-error") or web.get("budget-limits-hit") or web.get("coverage-limits") or web.get("supplement", {}).get("budget-limits-hit") else "Completed"
        self.finish([Section('SCAN RESULTS — DASHBOARD IMPORT'), f'Totals : {counts_line(counts)}',
                     f'Relations : {len(payload.get("relations", []))}',
                     f'Port bindings : {len(payload.get("portBindings", []))}', '',
                     Section('WEB URL RESULTS — SEPARATE REPORT'),
                     f'Observed URL references : {url_report.get("observed-url-references", 0)}',
                     f'HTTP status filter : {safe_text(status_filter)}',
                     f'URLs matching filter : {url_report.get("matching-url-total", 0)}',
                     'Only recorded HTTP responses count as matching URLs.',
                     'HTTP 404 is excluded from URL export; retained in diagnostics.',
                     'Unverified references remain in diagnostics.',
                     'Confirmed URL assets are included in the Dashboard import when eligible.', '',
                     Section('OUTPUT'), f'Recon JSON : {safe_text(output_path)}',
                     f'Pipeline report : {safe_text(output_path.with_name(output_path.stem + "_pipeline" + output_path.suffix))}',
                     *([f'Filtered URL report : {safe_text(url_path)}'] if url_path else []),
                     *([f'Run details : {safe_text(details_path)}'] if details_path else []), '',
                     Section('PENTESTER DASHBOARD'),
                     'Import the Recon JSON into Pentester Dashboard:',
                     'https://github.com/eZer-Net/pentester-dashboard'], status=status)

    def abort(self) -> None:
        self.finish(status='Interrupted or failed')

    @staticmethod
    def render_page(page) -> None:
        title = safe_text(page.url)
        try:
            status = f'{page.status} {HTTPStatus(page.status).phrase}' if page.status is not None else 'No response'
        except ValueError:
            status = str(page.status)
        lines = [f'Depth : {page.depth} / {page.max_depth}', f'HTTP : {status}']
        if page.requested_url != page.url:
            lines.append(f'Requested : {safe_text(page.requested_url)}')
        if not page.complete:
            lines.append('Response : incomplete or unavailable')
        lines.extend(['', Section('NEW ADDRESS OBSERVATIONS'), f'Found : {counts_line(page.counts)}',
                      f'Artifacts inspected : {page.artifacts}',
                      f'From artifacts : {counts_line(page.artifact_counts)}'])
        if page.counts.get('ip'):
            lines.append('Content IPs are unverified observations')
        if not any(page.counts.values()):
            lines.append('No new relevant observations recorded')
        print_block(title, lines)
