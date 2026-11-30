# Functionality

## Purpose and input

The project aggregates infrastructure observations for one target domain into an IP-centric graph and independent evidence reports. The public CLI accepts one domain; a URL supplied as the target is reduced to its hostname. Legacy internal JSON asset helpers are not a public CLI input mode. The hostname itself defines the scope root, not an automatically inferred registrable domain.

## Capabilities and tools

| Component | Responsibility |
|---|---|
| theHarvester | Passive OSINT; raw and normalized findings |
| crt.sh | Certificate Transparency names |
| Python DNS resolver | Host/address associations, wildcard checks and reverse DNS evidence |
| ProjectDiscovery HTTPX | HTTP availability and status metadata |
| Internal Web Discovery | Static analysis of permitted web content and references |
| Gobuster / SecLists | Optional active DNS discovery / DNS label wordlists |
| CDNCheck | Provider classification |
| Nmap | TCP port and service observations on eligible IP groups |

## Pipeline

```mermaid
flowchart TD
 A[1. Passive OSINT] --> B[2. Standardization and web discovery]
 B --> C[3. Optional DNS discovery and supplement]
 C --> D[4. Asset relation graph]
 D --> E[5. Infrastructure enrichment]
 E --> F[6. Report generation]
```

### 1. Passive OSINT

| Property | Behavior |
|---|---|
| Purpose | Obtain initial candidates |
| Input | Target domain and optional OSINT credentials |
| Processing | Combine theHarvester and Certificate Transparency findings; include the target |
| Tools | theHarvester, crt.sh |
| Rules | Normalize and deduplicate candidate records; keep URL observations separately |
| Output | Candidate hosts and IP observations; source summary |
| Artifacts | Raw theHarvester JSON and passive-stage journal |
| Dependencies | Tool readiness and external sources |
| Failure handling | Preserve available results; record source errors; a missing result is not proof of absence |

### 2. Standardization and web discovery

| Property | Behavior |
|---|---|
| Purpose | Associate candidates with addresses and collect web observations |
| Input | Passive candidates, OSINT URL observations, RunConfig |
| Processing | Normalize, resolve distinct hosts, evaluate wildcard and scope rules, validate HTTP entry points and process web references |
| Tools | Python resolver, HTTPX, internal Web Discovery |
| Rules | Separate DNS existence, HTTP availability, web permission and export filter |
| Output | IP groups, unresolved entries, observations and accepted web host candidates |
| Artifacts | Entry-validation and web journal snapshots |
| Dependencies | Stage 1 |
| Failure handling | Individual errors and coverage limits remain diagnostic; web stage can be disabled |

### 3. Optional active DNS discovery

| Property | Behavior |
|---|---|
| Purpose | Supplement discovery |
| Input | Domain, configured DNS profile and existing report |
| Processing | Merge additional DNS candidates, standardize and validate; permitted new entry points may receive supplemental web processing |
| Tools | Gobuster, DNS, HTTPX, shared Web Discovery session |
| Rules | Disabled by default; wildcard policy and remaining web budgets apply |
| Output | Additional accepted/unresolved candidates and source counters |
| Artifacts | Active-DNS stage snapshot |
| Dependencies | Stage 2 and wordlist readiness |
| Failure handling | Disabled stage is skipped; partial evidence retained |

### 4. Asset relation graph

| Property | Behavior |
|---|---|
| Purpose | Consolidate discovered infrastructure |
| Input | All normalized groups |
| Processing | Build IP group map for unique enrichment targets |
| Tools | Internal graph and standardization services |
| Rules | Multiple DNS associations may coexist; unresolved names are separate |
| Output | IP-centric intermediate graph |
| Artifacts | Graph snapshot |
| Dependencies | Discovery stages completed |
| Failure handling | Unresolved assets remain reviewable |

### 5. Infrastructure enrichment

| Property | Behavior |
|---|---|
| Purpose | Classify infrastructure and record network service observations |
| Input | Unique IP groups |
| Processing | CDNCheck followed by eligible Nmap jobs |
| Tools | CDNCheck, Nmap |
| Rules | Provider detections and CDNCheck errors skip port research; export state filter is independent |
| Output | Provider, port and service metadata |
| Artifacts | Enrichment snapshot and command metadata |
| Dependencies | Stage 4 |
| Failure handling | Preserve partial records and error/skip reason; no result does not mean closed ports |

### 6. Report generation

| Property | Behavior |
|---|---|
| Purpose | Produce the Dashboard import and review files |
| Input | Live report, filters and existing HTTP journal |
| Processing | Serialize diagnostic data, build import, enforce limits, generate URL catalog and HTTP summary |
| Tools | Internal graph, reporting and URL-report services |
| Rules | Import and diagnostic contracts differ; only recorded qualifying URL statuses are exported |
| Output | Recon JSON, pipeline JSON, URL JSON |
| Artifacts | Export snapshot, HTTP summary, final journal events |
| Dependencies | Previous stages |
| Failure handling | Diagnostic file written first; interrupted runs may save partial reports |

## Data lifecycle

A finding is a source observation, not automatically an accepted asset. Normalization and deduplication produce candidates; DNS associations form groups; HTTP results describe availability; provider/port records enrich existing groups. Final publication applies independent export rules. See [Output](output.md) for exact distinctions.

## Non-goals and limitations

This is not a browser, vulnerability scanner, exploitation framework, technology-fingerprinting engine, or RDAP client. No automatic Dashboard upload is implemented. Coverage depends on upstream data, DNS, service availability, static extraction, limits and runtime versions. A provider miss is not an ownership proof. Port bindings describe a related IP, not a verified virtual-host service. The URL catalog is a filtered subset, not a complete crawl history. See [Web discovery](web-discovery.md).

## Dashboard integration

Import only the main Recon JSON into Pentester Dashboard. The other files support review and troubleshooting; see [Output](output.md).
