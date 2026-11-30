"""Compatibility import for the former orchestrator module.

The real composition is in app.workflows.recon. Aliasing the module preserves
legacy monkeypatch paths as well as class identity; no workflow is instantiated.
"""
import sys
from recon_attack_surface_discovery.app.workflows import recon

sys.modules[__name__] = recon
