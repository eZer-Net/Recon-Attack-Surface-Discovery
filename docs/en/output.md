# Output

## Overview and layout

Reports are stored under the project `Results/` directory. `<run>` means `<safe-domain>_YYYYMMDD_HHMMSS` (local time); the raw OSINT file is not timestamped. Files are created as needed: disabled, failed or interrupted stages may leave some absent. Temporary JSON files use `.json.tmp` before replacement.

```text
Results/
├── <domain>-theharvester.json
├── <run>.json
├── <run>_pipeline.json
├── <run>_urls.json
└── <run>_details/
    ├── logs/
    │   ├── pipeline-events.jsonl
    │   ├── commands.jsonl
    │   ├── scope.jsonl
    │   ├── errors.jsonl
    │   └── http-exchanges.jsonl
    └── artifacts/
        ├── 01-passive.jsonl
        ├── 02-entry-validation.jsonl
        ├── 02-web.jsonl
        ├── 03-active-dns.jsonl
        ├── 04-graph.jsonl
        ├── 05-enrichment.jsonl
        ├── 06-export.jsonl
        └── web/
            ├── inventory.jsonl
            ├── references.jsonl
            ├── pages.jsonl
            ├── coverage.jsonl
            ├── http-status-summary.jsonl
            └── blobs/<sha256>.bin
```

## File inventory

Paths below are relative to `Results/`; `D` denotes `<run>_details/`. JSONL is one JSON object per line, appended as events occur.

| File | Producer / format | Creation and contents / purpose |
|---|---|---|
| `<domain>-theharvester.json` | Passive service / JSON | OSINT stage; canonical console snapshot with sections reconstructed from tool payload and text, reused filename; not a byte-for-byte upstream JSON copy |
| `<run>.json` | reporting + graph / JSON | Checkpoints and final import; Dashboard contract |
| `<run>_pipeline.json` | reporting / JSON | Written before main import; diagnostic groups and provenance |
| `<run>_urls.json` | url_report / JSON | Normal finalization; filtered URL catalog |
| `D/logs/pipeline-events.jsonl` | RunJournal / JSONL | Operational events during run |
| `D/logs/commands.jsonl` | runtime + journal / JSONL | Tool execution metadata after commands |
| `D/logs/scope.jsonl` | RunJournal / JSONL | Scope denial events |
| `D/logs/errors.jsonl` | RunJournal / JSONL | Selected failure, interruption and HTTP error events |
| `D/logs/http-exchanges.jsonl` | transport audit / JSONL | Recorded internal web request/response metadata |
| `D/artifacts/01-passive.jsonl` | pipeline / JSONL | Passive source and candidate snapshot |
| `D/artifacts/02-entry-validation.jsonl` | pipeline / JSONL | Entry groups, unresolved and HTTPX stats |
| `D/artifacts/02-web.jsonl` | pipeline / JSONL | Web observations, summary and provenance |
| `D/artifacts/03-active-dns.jsonl` | pipeline / JSONL | Active-stage flag, stats and candidates |
| `D/artifacts/04-graph.jsonl` | pipeline / JSONL | Intermediate group, unresolved and unmapped records |
| `D/artifacts/05-enrichment.jsonl` | pipeline / JSONL | Enriched groups and tool counters |
| `D/artifacts/06-export.jsonl` | console session / JSONL | Final summary and output filename |
| `D/artifacts/web/inventory.jsonl` | RunJournal / JSONL | HTTP records with status |
| `D/artifacts/web/references.jsonl` | web result audit / JSONL | Serialized observations |
| `D/artifacts/web/pages.jsonl` | web result audit / JSONL | Page summary dataclasses |
| `D/artifacts/web/coverage.jsonl` | web result audit / JSONL | Stats, limits and errors |
| `D/artifacts/web/http-status-summary.jsonl` | console session / JSONL | Final aggregate of recorded HTTP exchanges |
| `D/artifacts/web/blobs/<sha256>.bin` | RunJournal / bytes | Opt-in eligible body copy, content-addressed |

## Main import contract

Only the final `<run>.json` is intended for Pentester Dashboard import. Its canonical root keys are `assets`, `relations` and `portBindings`. Asset types are `ip`, `domain`, `subdomain` and `url`; IDs are local integers assigned during serialization. Optional fields include `notes`, `ports` (IP only) and `statusCode` (non-IP). Relations use `HOSTS` (IP → host), `HAS_SUBDOMAIN` (domain → subdomain) and `HAS_URL` (domain/subdomain → URL). Each child has at most one primary parent. Host values deduplicate case-insensitively; canonical URL paths remain case-sensitive. Unresolved names and confirmed URL observations without a known parent can be included without a relation. Final URL assets are selected from the existing filtered `_urls.json` report, without additional network requests. The separate URL report retains all selected response codes; the import uses the lowest recorded matching code and lists the others in notes.

Port records have `port`, `protocol`, `state` and optional `service`, `version`, `notes`. Deduplication per IP uses port/protocol and precedence open > filtered > unknown > closed. Open port bindings use `MANUAL` for hosts; `URL_INFERRED` links a URL only to a matching existing open TCP port of its related host. Non-open selected states remain in IP-owned ports. The legacy in-memory builder and intermediate checkpoints retain the historical `unresolvedPorts` extension; it is not emitted in the canonical final CLI payload. `open-filtered` selects the union of open and filtered, not a literal Nmap state.

Synthetic minimal import (documentation-only):

```json
{
  "assets": [
    {"id": 1, "value": "192.0.2.10", "type": "ip"},
    {"id": 2, "value": "example.test", "type": "domain"}
  ],
  "relations": [
    {"parentAssetId": 1, "childAssetId": 2, "relationType": "HOSTS", "isPrimary": true}
  ],
  "portBindings": []
}
```

Existing dashboard-size checks: 2,000 assets; 5,000 relations; 10,000 port bindings; asset value length 2,048; 500 ports per asset; JSON 50 MiB. Checkpoints do not enforce these limits. If the canonical result exceeds them, the complete JSON is still saved without truncation and the CLI reports an export error; acceptance by the dashboard is not guaranteed. A filesystem write failure can leave an earlier checkpoint.

## Diagnostic report

`_pipeline.json` retains `summary`, `ips`, `unresolved-assets`, `unmapped-assets`, `theharvester-url-observations`, `web-observations`, `asset-provenance`, `scope-admissions`, `events`. IP groups contain domain/subdomain associations, HTTPX, CDN and port records. The diagnostic report is a serialized view, not a complete memory dump. Source notes and provenance preserve discovery origin and decisions; raw OSINT is separate. Diagnostic files are not Dashboard import files.

## URL report and status summary

`_urls.json` selects observed in-scope HTTP(S) URLs of eligible kinds (navigation/API/WebSocket references, with actual HTTP(S) scheme required; OSINT URL observations separately considered). The existing HTTP journal is authoritative for exact query-free request URLs when present; otherwise explicit observation status can be used. OSINT sightings alone are not status evidence. Redirect target status does not substitute for request status; redacted queries cannot be joined across variants. 404 is always excluded, other recorded statuses are selected by HTTP filter. Matching URLs are sorted and deduplicated by public representation with merged statuses and evidence. Unverified, external and nonmatching references are omitted from this export.

```json
{
  "http-status-filter": "all",
  "excluded-http-status-codes": [404],
  "observed-url-references": 1,
  "http-url-candidates": 1,
  "http-urls-with-recorded-status": 1,
  "matching-url-total": 1,
  "urls": [
    {"url": "https://example.test/", "status-codes": [200], "evidence": ["http-exchanges"], "query-redacted": false}
  ],
  "catalog-truncated": false
}
```

The HTTP status summary is separate: `schema-version` 2, count unit `recorded-exchanges`, no export filter; it excludes 404 from distributions, counts missing/invalid responses separately, and groups by status and neutral path extension buckets. It does not include paths or raw bodies. One URL may contribute multiple exchanges. See [Web discovery](web-discovery.md) for observation semantics.

## Journals, artifact metadata and retention

Journal rows carry UTC `timestamp`, `sequence`, `stage` and record-specific fields. Tool logs record basename/label, exit code, outcome, duration, stdout/stderr size and SHA-256, not full command or raw streams. HTTP exchanges record public request/response URLs, method, purpose/kind, status, protocol/media type, completeness, decoded size, SHA-256, wire attempts, source/redirect URL and stop reason/error type. Journal sanitization removes sensitive-named fields and redacts query values; it is not a guarantee of anonymization. Raw OSINT and diagnostic JSON have different handling and may contain sensitive data.

Bodies are not saved by default. `RECON_SAVE_WEB_BODIES=1` allows copying already-fetched complete successful 2xx textual bodies of eligible media types, capped at 128 MiB of blob data; SHA-256 deduplicates blobs. No extra requests occur. Journal directories/files are created with restrictive modes (0700/0600 where created by the journal). Keep all reports private and review before sharing.

## Partial results and counters

Parallel checkpoints write intermediate reports at a throttled 15-second interval and final stage flush; graceful stop attempts final persistence and returns 130. Normal URL export and final HTTP summary are not guaranteed on interruption or earlier errors. Journal write failures are counted and normally do not invalidate an already received response. Review stage events and console completion state. Console counts refer separately to graph assets, ports, requests, observations and matching URLs, as described in [CLI](cli.md).
