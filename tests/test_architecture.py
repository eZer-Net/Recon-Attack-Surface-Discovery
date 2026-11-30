"""Architecture boundary tests.

The layer graph codified here is the outcome of the architectural
normalization stage:

    app            -> everything (composition root: cli, wiring, bootstrap)
    services       -> shared, infrastructure, ui, web_discovery
                      (+ one app leaf: app.cli, the frozen CLI contract)
    web_discovery  -> shared only (stdlib engine, zero internal deps today)
    ui             -> ui only (presentation; resolves its own submodules)
    infrastructure -> shared (+ one documented exception:
                      runtime imports ui for live progress rendering of
                      long-running tool commands)
    shared core    -> nothing (models / errors / normalization are the
                      foundation of every other layer)
    shared facade  -> ui + infrastructure re-exports (keeps the historical
                      single import site for service modules)

Two checkers live here: ``collect_imports`` turns module source into
resolved internal import targets (and flags relative imports, which the
package forbids), ``boundary_violations`` applies the layer rules.
Positive cases walk the real package tree with ``ast``; negative cases
feed synthetic modules through the same rule engine.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

PKG = "recon_attack_surface_discovery"
PKG_ROOT = Path(__file__).resolve().parents[1] / "src" / PKG

LAYERS = ("app", "services", "web_discovery", "ui", "infrastructure", "shared")

# Layer -> layers it may import (same layer is always allowed).
ALLOWED = {
    "app": set(LAYERS) | {"root"},
    "services": {"services", "web_discovery", "infrastructure", "shared"},
    "web_discovery": {"web_discovery", "shared"},
    "ui": {"ui", "shared"},
    "infrastructure": {"infrastructure", "shared"},
    "shared": {"shared"},
}

# (module, target layer) exceptions, each with its reason.
MODULE_EXCEPTIONS: dict[str, set[str]] = {}

# Precise legacy/launcher seams, not general reverse-layer permissions.
COMPATIBILITY_EDGES = {
    (f"{PKG}.__main__", f"{PKG}.app.bootstrap"),
    (f"{PKG}.services.orchestrator_service", f"{PKG}.app.workflows.recon"),
    (f"{PKG}.compatibility", f"{PKG}.infrastructure.runtime"),
    (f"{PKG}.compatibility", f"{PKG}.ui"),
    (f"{PKG}.compatibility", f"{PKG}.ui.adapter"),
    (f"{PKG}.services.input_service", f"{PKG}.compatibility"),
    (f"{PKG}.services.tool_service", f"{PKG}.compatibility"),
}


def module_layer(module: str) -> str:
    if module == PKG:
        return "root"
    parts = module.split(".")
    if parts[0] != PKG:
        return "external"
    if len(parts) < 2:
        return "root"
    return parts[1] if parts[1] in LAYERS else "root"


def _module_name(path: Path) -> str:
    """Importable module name for a file path; ``__init__`` maps to its package."""
    rel = path.with_suffix("").relative_to(PKG_ROOT.parent)
    parts = [part for part in rel.parts if part]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else PKG


def package_modules() -> set[str]:
    """Every importable module name inside the package."""
    found = {PKG}
    for path in PKG_ROOT.rglob("*.py"):
        found.add(_module_name(path))
    return found


def _is_type_checking(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _walk_runtime(node: ast.AST):
    """Yield child nodes, skipping ``if TYPE_CHECKING:`` blocks: type-only
    imports are annotations, not runtime dependency edges."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.If) and _is_type_checking(child.test):
            continue
        yield child
        yield from _walk_runtime(child)


def collect_imports(module: str, source: str, known: set[str]) -> tuple[list[tuple[str, int, str]], list[tuple[int, str]]]:
    """Resolved (lineno, target_module) internal imports and relative-import flags."""
    tree = ast.parse(source)
    targets: list[tuple[int, str]] = []
    relative: list[tuple[int, str]] = []
    for node in _walk_runtime(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == PKG or alias.name.startswith(PKG + "."):
                    targets.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                relative.append((node.lineno, node.module or ""))
                continue
            base = node.module or ""
            if base == PKG or base.startswith(PKG + "."):
                for alias in node.names:
                    candidate = f"{base}.{alias.name}"
                    # `from pkg.sub import name`: a submodule when it exists,
                    # otherwise a value exported by pkg.sub itself.
                    targets.append((node.lineno, candidate if candidate in known else base))
    return targets, relative


def boundary_violations(module: str, target: str) -> list[str]:
    """Rule engine: why ``module`` may not import ``target`` (empty = allowed)."""
    if not target.startswith(PKG):
        return []
    source_layer = module_layer(module)
    target_layer = module_layer(target)
    if source_layer == target_layer:
        return []
    if (module, target) in COMPATIBILITY_EDGES:
        return []
    if target_layer in MODULE_EXCEPTIONS.get(module, set()):
        return []
    if target_layer in ALLOWED.get(source_layer, set()):
        return []
    return [f"{module} ({source_layer}) cannot import {target} ({target_layer})"]


def scan_package() -> tuple[list[str], list[tuple[str, int]]]:
    """Walk the real tree; return boundary violations and relative imports."""
    known = package_modules()
    violations: list[str] = []
    relative: list[tuple[str, int]] = []
    for path in sorted(PKG_ROOT.rglob("*.py")):
        module = _module_name(path)
        targets, relative_hits = collect_imports(module, path.read_text(encoding="utf-8"), known)
        for lineno, target in targets:
            violations.extend(f"line {lineno}: {reason}" for reason in boundary_violations(module, target))
        for lineno, _imported in relative_hits:
            relative.append((module, lineno))
    return violations, relative


class ArchitectureBoundaryTestCase(unittest.TestCase):
    """Positive cases: the real package respects the layer graph."""

    def test_package_respects_layer_boundaries(self):
        violations, _relative = scan_package()
        self.assertEqual(
            violations,
            [],
            "layer boundary violations found:\n" + "\n".join(violations),
        )

    def test_package_has_no_relative_imports(self):
        _violations, relative = scan_package()
        self.assertEqual(
            relative,
            [],
            "relative imports are not used in the package:\n"
            + "\n".join(f"{module}:{lineno}" for module, lineno in relative),
        )

    def test_app_cli_leaf_depends_only_on_shared(self):
        source = (PKG_ROOT / "app" / "cli.py").read_text(encoding="utf-8")
        targets, _relative = collect_imports(f"{PKG}.app.cli", source, package_modules())
        foreign = [target for _lineno, target in targets if module_layer(target) not in {"shared", "root"}]
        self.assertEqual(
            foreign,
            [],
            f"app.cli must stay a leaf (shared only); found: {foreign}",
        )


class ArchitectureRuleEngineTestCase(unittest.TestCase):
    """Negative cases: the rule engine flags intentionally broken edges."""

    def _assert_flagged(self, module: str, target: str):
        self.assertTrue(boundary_violations(module, target), f"expected violation: {module} -> {target}")

    def _assert_allowed(self, module: str, target: str):
        self.assertEqual(boundary_violations(module, target), [], f"expected allowed: {module} -> {target}")

    def test_infrastructure_cannot_import_services(self):
        self._assert_flagged(f"{PKG}.infrastructure.runtime", f"{PKG}.services.input_service")

    def test_infrastructure_cannot_import_app(self):
        self._assert_flagged(f"{PKG}.infrastructure.events", f"{PKG}.app.wiring")

    def test_ui_cannot_import_services(self):
        self._assert_flagged(f"{PKG}.ui.theme", f"{PKG}.services.standardization")

    def test_ui_cannot_import_infrastructure(self):
        self._assert_flagged(f"{PKG}.ui.components.blocks", f"{PKG}.infrastructure.runtime")

    def test_shared_core_cannot_import_any_layer(self):
        for target in (
            f"{PKG}.services.enrichment",
            f"{PKG}.ui.theme",
            f"{PKG}.infrastructure.runtime",
            f"{PKG}.app.bootstrap",
        ):
            self._assert_flagged(f"{PKG}.shared.models", target)

    def test_web_discovery_cannot_import_services(self):
        self._assert_flagged(f"{PKG}.web_discovery.transport", f"{PKG}.services.orchestrator_service")

    def test_services_cannot_import_app_beyond_cli_leaf(self):
        self._assert_flagged(f"{PKG}.services.input_service", f"{PKG}.app.wiring")
        self._assert_flagged(f"{PKG}.services.tool_service", f"{PKG}.app.bootstrap")

    def test_rule_engine_accepts_documented_edges(self):
        self._assert_allowed(f"{PKG}.app.bootstrap", f"{PKG}.services.orchestrator_service")
        self._assert_flagged(f"{PKG}.services.orchestrator_service", f"{PKG}.app.cli")
        self._assert_allowed(f"{PKG}.services.orchestrator_service", f"{PKG}.app.workflows.recon")
        self._assert_allowed(f"{PKG}.services.enrichment", f"{PKG}.shared")
        self._assert_flagged(f"{PKG}.infrastructure.runtime", f"{PKG}.ui")
        self._assert_flagged(f"{PKG}.shared", f"{PKG}.infrastructure.workspace")
        self._assert_flagged(f"{PKG}.shared", f"{PKG}.ui.theme")
        self._assert_allowed(f"{PKG}.web_discovery.service", f"{PKG}.shared.models")
        self._assert_allowed(f"{PKG}.ui.theme", f"{PKG}.ui.console")

    def test_relative_import_is_flagged_by_collector(self):
        source = "from . import sibling\nfrom ..shared import models\n"
        _targets, relative = collect_imports(f"{PKG}.services.fake", source, package_modules())
        self.assertEqual(len(relative), 2, relative)

    def test_type_checking_imports_are_not_dependency_edges(self):
        source = (
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from recon_attack_surface_discovery.services.input_service import InputService\n"
        )
        targets, _relative = collect_imports(f"{PKG}.app.cli", source, package_modules())
        self.assertEqual(targets, [])

    def test_external_and_stdlib_imports_are_ignored(self):
        targets, relative = collect_imports(
            f"{PKG}.services.fake",
            "import json\nfrom pathlib import Path\nimport thirdparty\n",
            package_modules(),
        )
        self.assertEqual((targets, relative), ([], []))


if __name__ == "__main__":
    unittest.main()
