# Architecture

## Overview and principles

A layered Python CLI with a composition root, procedural stage services and explicit structural contracts. This is not a distributed microservice deployment: root `services/` wrappers are separate entry scripts for internal components. Application orchestration is separated from parsing, process management, presentation and serialization. Some legacy imports are retained for compatibility.

## Source layout

All significant source modules, scripts and tests from the release are listed below. Documentation, runtime `bin/`, generated `Results/`, caches and installed upstream repositories are excluded from the expanded source tree; see [Documentation](README.md) and [Output](output.md) for their layouts.

```text
Recon-Attack-Surface-Discovery/
├── .github/
│   └── workflows/
│       ├── ci.yml  # CI smoke and unit tests
│       └── install-audit.yml  # installation audit workflow
├── examples/
│   └── theharvester.env.example  # optional API configuration example
├── scripts/
│   ├── build-release.py  # release packaging
│   ├── harvester-inventory.py  # theHarvester runtime inventory
│   ├── install-go.sh  # managed Go setup
│   ├── runtime-inventory.py  # runtime diagnostics
│   └── runtime.sh  # runtime path and Python selection
├── services/
│   ├── input_service/
│   │   └── main.py  # input service wrapper
│   ├── orchestrator_service/
│   │   └── main.py  # orchestrator wrapper
│   └── tool_service/
│       └── main.py  # tool management wrapper
├── src/
│   ├── recon_attack_surface_discovery/
│   │   ├── app/
│   │   │   ├── workflows/
│   │   │   │   ├── __init__.py  # package initialization / exports
│   │   │   │   ├── console_session.py  # session lifecycle and report persistence
│   │   │   │   ├── dependencies.py  # workflow dependency contract
│   │   │   │   ├── pipeline.py  # pipeline entry or stage sequence
│   │   │   │   └── recon.py  # orchestrator adapter
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── __main__.py  # module entry point
│   │   │   ├── bootstrap.py  # application entry
│   │   │   ├── cli.py  # argument parsing and RunConfig
│   │   │   └── wiring.py  # composition root
│   │   ├── infrastructure/
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── configuration.py  # tool catalog and environment settings
│   │   │   ├── events.py  # event bus
│   │   │   ├── install.py  # upstream release installation
│   │   │   ├── parallel.py  # parallel work and checkpoints
│   │   │   ├── process_progress.py  # process progress adapter
│   │   │   ├── run_journal.py  # run-local diagnostics and artifacts
│   │   │   ├── runtime.py  # process and signal management
│   │   │   ├── runtime_guard.py  # runtime security checks
│   │   │   └── workspace.py  # project filesystem layout
│   │   ├── services/
│   │   │   ├── discovery/
│   │   │   │   ├── __init__.py  # package initialization / exports
│   │   │   │   ├── active_dns.py  # wordlist and wildcard helpers
│   │   │   │   ├── active_stage.py  # active DNS stage
│   │   │   │   ├── passive.py  # OSINT parsing and normalization
│   │   │   │   └── passive_stage.py  # OSINT source stage execution
│   │   │   ├── scope/
│   │   │   │   ├── __init__.py  # package initialization / exports
│   │   │   │   └── target_scope.py  # target membership and denial tracking
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── enrichment.py  # tool output parsing and normalization
│   │   │   ├── enrichment_stage.py  # tool execution adapters
│   │   │   ├── export_policy.py  # Dashboard admission rules
│   │   │   ├── graph.py  # graph and export contract
│   │   │   ├── input_service.py  # input, prompts and DNS helpers
│   │   │   ├── orchestrator_service.py  # legacy module alias
│   │   │   ├── reporting.py  # persistence and provenance
│   │   │   ├── source_notes.py  # export note formatting
│   │   │   ├── standardization.py  # grouping and result application
│   │   │   ├── standardization_stage.py  # DNS/HTTP admission and merge stages
│   │   │   ├── tool_service.py  # tool readiness, setup and API keys
│   │   │   ├── url_report.py  # URL export and status summaries
│   │   │   └── web_stage.py  # seed selection and web session integration
│   │   ├── shared/
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── contracts.py  # structural/data contracts
│   │   │   ├── errors.py  # shared exception types
│   │   │   ├── models.py  # RunConfig and normalized assets
│   │   │   └── normalization.py  # address normalization
│   │   ├── ui/
│   │   │   ├── components/
│   │   │   │   ├── __init__.py  # package initialization / exports
│   │   │   │   ├── blocks.py  # framed console blocks
│   │   │   │   ├── progress.py  # progress widgets
│   │   │   │   └── prompts.py  # prompt widgets
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── adapter.py  # console port implementation
│   │   │   ├── console.py  # console compatibility facade
│   │   │   ├── presenter.py  # presentation helpers
│   │   │   ├── scan_view.py  # compact six-stage view
│   │   │   ├── theme.py  # terminal theme
│   │   │   └── views.py  # configuration and stage views
│   │   ├── web_discovery/
│   │   │   ├── __init__.py  # package initialization / exports
│   │   │   ├── budget.py  # web coverage accounting
│   │   │   ├── classification.py  # resource and observation classification
│   │   │   ├── contracts.py  # structural/data contracts
│   │   │   ├── extractors.py  # static content extraction
│   │   │   ├── navigation.py  # queue, redirects and resource traversal
│   │   │   ├── normalization.py  # address normalization
│   │   │   ├── observations.py  # bounded provenance ledger
│   │   │   ├── presentation.py  # web page summaries
│   │   │   ├── scope.py  # web request scope and DNS guard
│   │   │   ├── service.py  # web discovery session facade
│   │   │   └── transport.py  # HTTP(S) transport and sessions
│   │   ├── __init__.py  # package initialization / exports
│   │   ├── __main__.py  # module entry point
│   │   └── compatibility.py  # legacy compatibility adapters
│   └── pipeline.py  # pipeline entry or stage sequence
├── tests/
│   ├── fixtures/
│   │   └── architecture_golden.json  # architecture contract fixture
│   ├── test_architecture.py  # tests: architecture
│   ├── test_architecture_finalization.py  # tests: architecture finalization
│   ├── test_cli_config.py  # tests: cli config
│   ├── test_compact_pipeline_ui.py  # tests: compact pipeline ui
│   ├── test_console_ui.py  # tests: console ui
│   ├── test_discovery_pipeline.py  # tests: discovery pipeline
│   ├── test_final_stabilization.py  # tests: final stabilization
│   ├── test_functional_fixes.py  # tests: functional fixes
│   ├── test_functional_stabilization.py  # tests: functional stabilization
│   ├── test_hardening_wave.py  # tests: hardening wave
│   ├── test_http_summary.py  # tests: http summary
│   ├── test_preparatory_fixes.py  # tests: preparatory fixes
│   ├── test_recon_export.py  # tests: recon export
│   ├── test_release_installation.py  # tests: release installation
│   ├── test_release_port_policy.py  # tests: release port policy
│   ├── test_run_diagnostics.py  # tests: run diagnostics
│   ├── test_runtime_isolation.py  # tests: runtime isolation
│   ├── test_security_diagnostics.py  # tests: security diagnostics
│   ├── test_tool_readiness.py  # tests: tool readiness
│   ├── test_url_report_ui.py  # tests: url report ui
│   ├── test_web_depths.py  # tests: web depths
│   ├── test_web_extractors.py  # tests: web extractors
│   ├── test_web_normalization.py  # tests: web normalization
│   ├── test_web_pipeline.py  # tests: web pipeline
│   ├── test_web_scope.py  # tests: web scope
│   ├── test_web_service.py  # tests: web service
│   ├── test_web_transport.py  # tests: web transport
│   └── web_fixture.py  # local HTTP test fixture
├── .dockerignore  # build context exclusions
├── .gitignore  # ignored generated files
├── Dockerfile  # container build
├── LICENSE  # project license
├── README.md  # project introduction
├── THIRD_PARTY_NOTICES.md  # upstream notices
├── app.py  # Python entry point
├── install.sh  # platform installer
├── main.py  # legacy entry point
├── pyproject.toml  # package metadata and console entry
├── recon-attack-surface-discovery  # shell launcher
└── requirements.txt  # dependency declaration
```

## Application layer

`bootstrap.main(argv)` creates the orchestrator through `wiring.build_orchestrator()`. `wiring` supplies fresh `EventBus`, `ConsoleAdapter`, `CompactPipelineView`, services and `WorkflowDependencies`. `app/cli.py` converts arguments into `RunConfig`; `console_session` manages setup, the run journal and persistence. `pipeline` owns the stage order; `recon.PipelineOrchestratorService` delegates historical method names to independent implementations. The compatibility alias in `services/orchestrator_service.py` preserves class/module identity.

## Service layer

Discovery stage adapters collect passive and optional active records. Standardization services produce normalized assets, IP groups, unresolved and unmapped records. `web_stage` maps report records to seeds and merges candidates through standardization. Enrichment stage adapters execute external tools, while `enrichment` parses their results. `graph` owns the Dashboard contract; `export_policy` owns export admission; `reporting` persists diagnostic and import views; `url_report` builds an independent catalog without network requests.

## Web subsystem

The service facade coordinates `ScopeGuard`, `Budget`, `ObservationLedger`, `NavigationEngine` and `HttpTransport`. Extractors and classification/normalization are independent content utilities. `contracts` defines seed, request, response, observation, candidate, policy and result objects. The main and supplemental passes reuse a bounded session. See [Web discovery](web-discovery.md).

## Infrastructure layer

Workspace constants centralize project paths. Runtime/install modules handle subprocesses, runtime readiness and platform checks; parallel execution and progress are infrastructure adapters. `configuration` holds tool specifications and worker settings. `events` and `run_journal` separate operational events from command and HTTP metadata. The journal uses a context-local current run and synchronized append operations.

## UI and shared components

UI renders prompts, blocks, compact stage summaries and terminal themes. It receives data from application/services and does not decide discovery/export policy. Shared immutable dataclasses (`RunConfig`, `NormalizedAsset`), errors and Protocol interfaces provide common contracts. Legacy paths may still import compatibility adapters; the normal application route uses injected collaborators.

## Dependencies and data flow

```mermaid
flowchart TD
 L[Launchers] --> W[Bootstrap and wiring]
 W --> A[Application workflow]
 W --> U[Console adapter and view]
 A --> S[Stage services]
 S --> X[Web discovery]
 S --> I[Infrastructure and external tools]
 A --> R[Reporting and graph]
 A --> U
 S --> C[Shared contracts and models]
 X --> C
 R --> C
```

Stage services operate through structural collaborator protocols instead of constructing a new orchestrator. The live report dictionary is owned by the workflow and updated as work completes. DNS and session caches are run-local; the event snapshot and report are passed into serializers. Process interruption uses runtime signal state; the web session closes in a `finally` block. See [Functionality](functionality.md) for the data lifecycle and [Output](output.md) for the public data contract.

## Errors and extensibility

Shared errors distinguish pipeline, input, installation, tool interruption and graceful stop. Partial tool results and coverage limits are retained where possible. Extend the appropriate service/adapter, keep orchestration in application, and preserve output and compatibility contracts. New output types should not silently change Dashboard JSON; new network behaviors require explicit scope-policy review.

## Testing

CI runs `python3 app.py --help` and `python3 -m unittest discover -s tests -v` on Ubuntu/macOS and Python 3.10/3.12. Tests cover architecture and compatibility, runtime isolation/installation/readiness, pipeline order, normalization and scope, static extraction/depth/transport, provider eligibility, diagnostic handling, URL export and graph contracts. The local fixture supplies controlled HTTP responses; the golden architecture JSON records compatibility expectations. Unit tests do not prove live upstream behavior or installation across all platforms.
