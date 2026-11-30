# CLI

## Launch and modes

`./recon-attack-surface-discovery` launches the interactive session; `python3 app.py` is the Python entry point. No target prompts for a domain. A target alone still prompts for settings; any configuration flag selects non-interactive configuration (a missing target still prompts). The CLI accepts one domain, not a list. The workflow normalizes a URL to its host and strips a leading wildcard and trailing dot.

## Arguments and defaults

| Parameter | Description | Default | Allowed values |
|---|---|---|---|
| `target` | Scope root | Prompt | Domain, URL reduced to host |
| `--help`, `-h` | Help | Off | Switch |
| `--defaults` | Baseline without settings prompts | Off | Switch |
| `--dns` | DNS discovery profile | disabled | disabled, small, medium, large, custom |
| `--wordlist` | Custom DNS labels file | None | Existing validated path; implies custom if no profile |
| `--http-status` | Export HTTP status filter | all | all/any, codes 100–599 or 1xx–5xx classes |
| `--ports` | TCP selection | default | default/defaults, comma-separated integers 1–65535, full/all/1-65535 |
| `--full-scan` | Full TCP selection | Off | Switch; overrides `--ports` |
| `--port-states` | Port export states | open | open, filtered, open-filtered, all |
| `--no-web-discovery` | Disable web stage | Off | Switch |
| `--web-page-depth` | Page depth | 5 | 0–50, unlimited |
| `--web-artifact-depth` | Artifact depth | 1 | 0–50, unlimited |
| `--seed-status` | HTTPX seed admission | standard (2xx/3xx) | standard/default/defaults, all/any, codes or classes |
| `--allow-wildcard-candidates` | Retain wildcard candidates as probeable | Off | Switch |
| `--runtime-info` | Runtime inventory (shell launcher only) | Off | Sole argument |

The default ports are defined in `shared/models.py`; they are a fixed 28-port list. DNS profiles use up to 5,000 / 20,000 / 110,000 unique labels respectively. `custom` requires a wordlist; a wordlist with a different explicit profile is rejected. HTTP status selection does not define network permission. Depths do not remove hard budgets.

## Interactive configuration

The input service prompts for DNS, HTTP filtering, seed policy, ports, port-state filter, web discovery and depths. Enter accepts the displayed defaults. Configuration becomes a frozen `RunConfig`; there is no public config-file flag. OSINT is part of the pipeline, not a separate CLI profile.

## Environment

| Variable | Default / meaning |
|---|---|
| `RECON_ATTACK_SURFACE_DISCOVERY_HTTPX_WORKERS` | CPU-derived, 4–16 by default |
| `RECON_ATTACK_SURFACE_DISCOVERY_CDNCHECK_WORKERS` | CPU-derived, 4–12 by default |
| `RECON_ATTACK_SURFACE_DISCOVERY_PORTS_WORKERS` | CPU-derived, 2–4 by default |
| `RECON_ATTACK_SURFACE_DISCOVERY_DNS_WORKERS` | 10; clamped to 1–20 |
| `RECON_ATTACK_SURFACE_DISCOVERY_CRTSH_TIMEOUT` | 180 seconds; minimum 10 |
| `RECON_ATTACK_SURFACE_DISCOVERY_THEHARVESTER_TIMEOUT` | 3600 seconds; minimum 60 |
| `RECON_ATTACK_SURFACE_DISCOVERY_HTTPX_SUBMIT_DELAY_MS` | 500 ms; nonnegative |
| `RECON_HARVESTER_PYTHON` | Optional theHarvester interpreter path |
| `THEHARVESTER_API_KEYS_JSON` | Optional JSON mapping of source to credential fields |
| `THEHARVESTER_*` | Optional provider credentials; see `examples/theharvester.env.example` and `THEHARVESTER_API_ENV_MAP` in `services/tool_service.py` |
| `RECON_SAVE_WEB_BODIES` | Off; `1` enables eligible body storage |
| `NO_COLOR`, `FORCE_COLOR` | Terminal color preferences |

Worker values must be positive integers; DNS has an additional clamp. Runtime scripts set managed paths, uv directories and Go toolchain policy. Keep API credentials private: they may be written to theHarvester YAML configuration, not just held in memory.

## Console and automation

The compact view follows six stages (see [Functionality](functionality.md)). Processed counts count completed work items against submitted items; the parallel failed counter counts raised task exceptions, not every tool-level error returned as a record. Unique IP groups are enrichment targets, not the count of hostnames. Seeds, pages, artifacts, address observations, URL references, new and accepted candidates are distinct units. A reference is not necessarily verified. The final view counts the written Dashboard payload and the separate matching URLs; it is not the sum of stage counters.

Use `--help` for the current argument surface and `--defaults` to avoid settings prompts in authorized automation. For example, the following only displays help and checks tool readiness:

```bash
./recon-attack-surface-discovery --help
./install.sh --check-only
```

## Completion and interruption

Normal completion returns 0; argparse argument errors return 2; explicit tool interruption and handled final export failures return 1. Graceful interruption during the pipeline returns 130 and attempts to save the existing report. Other unhandled exceptions may terminate with an error; there is no comprehensive exit-code registry. Review the diagnostic report and logs rather than assuming that exit 0 proves full coverage. See [Output](output.md).
