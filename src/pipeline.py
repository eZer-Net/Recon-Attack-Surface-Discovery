#!/usr/bin/env python3
"""Backward-compatible pipeline module.

Re-exports the application bootstrap entry point. The composition itself
lives in ``recon_attack_surface_discovery.app``; this module keeps the
historical import path ``from pipeline import console_main`` working.
"""
from recon_attack_surface_discovery.app.bootstrap import main  # noqa: F401

# Historical name: console_main was the orchestrator's console entry.
console_main = main

__all__ = ["main", "console_main"]
