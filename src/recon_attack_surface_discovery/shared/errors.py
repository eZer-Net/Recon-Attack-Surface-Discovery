"""Domain errors shared by every layer.

No layer may define its own parallel exception hierarchy: these classes
are the single contract for pipeline, input, install, transport and
interruption failures.
"""
from __future__ import annotations


class PipelineError(RuntimeError):
    pass


class GracefulStop(Exception):
    pass


class InputValidationError(PipelineError):
    pass


class InstallError(PipelineError):
    pass


class ToolInterruptedError(PipelineError):
    """Do not retry a process that may have been stopped by endpoint protection."""
