"""Application layer: composition of the run.

Owns CLI parsing, dependency wiring and the bootstrap entry points.
Application depends on every other layer; nothing depends on the
application except the launchers (``app.py``, ``src/pipeline.py``,
``python -m recon_attack_surface_discovery.app``).
"""
