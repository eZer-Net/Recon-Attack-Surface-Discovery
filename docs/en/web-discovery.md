# Web discovery

## Purpose and input

The internal Web Discovery service analyzes existing web responses statically and returns candidates, typed observations, counters, errors and coverage limits. It does not execute JavaScript, submit forms, establish WebSocket sessions or emulate a browser. The stage receives HTTPX-confirmed entry URLs (standard 2xx/3xx, configurable) and eligible in-scope OSINT URLs. OSINT URL admission is distinct from HTTPX status admission.

## Transport and navigation

`WebDiscoveryService` owns the session, shared budget and observation ledger. `NavigationEngine` manages queued pages and artifacts, per-origin state, redirects, robots and sitemap processing. `HttpTransport` handles HTTP(S), TLS validation, timeouts, decoding and origin-scoped cookies. Connections use verified DNS addresses and check actual peer identity. Redirects are evaluated individually; external locations remain observations. Session state can persist between the initial and supplemental pass, while both share coverage limits. HTTPX is a separate process, not the internal session.

Pages and dependencies have separate depths. Page depth 0 permits initial pages only; artifact depth 0 disables dependency traversal, while artifact depth 1 permits direct dependencies. Traversal beyond configured depth is limited. `unlimited` removes the corresponding depth condition only. `robots.txt` and sitemap processing can affect navigation. HTTP rate-limit handling, response size and time budgets may stop a pass; a recorded response does not guarantee a complete body.

## Data sources and classification

| Source | Extracted data / treatment |
|---|---|
| HTML | Links, forms as references, scripts, styles, metadata and inline content; navigation depends on scope and depth |
| JavaScript | Statically extracted URLs, hosts, IPs and dependency references; no JS execution |
| JSON / configuration | Bounded traversal of strings/structured values; no arbitrary application calls |
| CSS | Resource and import references |
| Source maps | Source references and embedded source content where present |
| XML / sitemaps, robots | Navigation and sitemap metadata where recognized |
| Other text | Address observations when recognized; binary/static resources are not general-purpose parsed |
| HTTP connection and redirects | Status, peer, redirect target, transport metadata; peer IP is diagnostic |

Classification uses extension, media type and limited body inspection (`classification.py`). Ordinary images, fonts, media and PDF are static resources; they are not automatically included as interesting URLs. There is no universal extension-based rule promising export of all `.log` or `.xml` files. A discovered WebSocket reference is not a connected socket. External links are not fetched by the internal crawler merely because they are referenced.

## Normalization and deduplication

Canonicalization resolves relative references against their base, normalizes host/scheme and removes fragments; invalid or credential-bearing addresses are rejected by scope processing. URL observations are typed (domain, subdomain, IP, navigation, API, WebSocket, script, configuration, source map, static and external references). Template/test values and ordinary static references may be excluded or counted rather than retained. The bounded ledger deduplicates by (kind, value), retains first provenance and counts duplicates/exclusions. Scheme and host identity are case-insensitive; path and query remain case-sensitive. Queue deduplication can ignore known tracking parameters; functional parameters remain distinct. Observation URLs redact sensitive query parameters by name, whereas journal and URL-export projections replace the entire query with REDACTED.

## Observation, verification, publication

1. An observation contains value, source URL/type, discovery method, depths, scope and validation status, and classification reason.
2. A host candidate must pass normal DNS/scope processing before acceptance; an observed content or HTTP-peer IP is not a scan target by itself.
3. A verified HTTP response is evidence of a request/status, even if the body is incomplete. A reference may remain unverified.
4. The separate URL export selects only in-scope HTTP(S) candidates of supported observation kinds with recorded qualifying status; 404 is excluded. Other records remain in the bounded diagnostic catalog or HTTP journal when collected. No new requests are issued to build the export.

See [Output](output.md) for file contracts and status evidence rules.

## Coverage and budgets

The standard internal `WebDiscoveryPolicy` has these finite ceilings (not CLI-tunable except the two depths):

| Setting | Value |
|---|---:|
| Page / artifact depth | 5 / 1 |
| Redirects | 5 |
| Connect / read timeout | 10 / 30 s |
| Request pause | 0.5 s |
| Maximum rate-limit wait | 15 s |
| DNS cache TTL | 300 s |
| Artifact / total decoded data | 15 / 128 MiB |
| Requests total / per host | 400 / 100 |
| Queue / candidate capacity | 5,000 / 500 |
| References per artifact | 5,000 |
| Time budget | 900 s |
| Observation records | 2,000 |
| JSON walk depth / nodes | 6 / 2,000 |
| Sitemap index depth | 3 |

The default port policy is HTTP 80 and HTTPS 443, extended by validated seed ports. Limits may leave partial observations; the journal records existing HTTP exchanges and coverage information. These limits do not bound the full Recon run or external tools. No body storage by default; optional eligible body retention is described in [Output](output.md).
