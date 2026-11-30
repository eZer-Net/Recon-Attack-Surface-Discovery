"""Structured synchronous events.

Simple, dependency-free event delivery: the workflow emits facts
(stage started/completed, source completed, scope denied, tool error,
report saved), subscribers record diagnostics. Events carry facts, never
decisions — critical decisions stay explicit return values/contracts.
No secrets are ever placed into event payloads.
"""
from __future__ import annotations

import threading
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

EventHandler = Callable[[Dict[str, Any]], None]


@dataclass(frozen=True)
class Event:
    """One structured pipeline fact."""

    type: str
    stage: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"type": self.type}
        if self.stage:
            payload["stage"] = self.stage
        if self.detail:
            payload["detail"] = self.detail
        return payload


class EventBus:
    """Synchronous in-process event dispatch.

    Subscriber failures never break the pipeline: an exception in a
    handler is swallowed by design — events are diagnostics, not control
    flow. Thread-safe subscription for the parallel stage executors.
    """

    def __init__(self, history_limit: int = 500):
        self._handlers: List[EventHandler] = []
        self._history: List[Dict[str, Any]] = []
        self._history_limit = history_limit
        self._subscriber_failures = 0
        self._lock = threading.Lock()

    def subscribe(self, handler: EventHandler) -> None:
        with self._lock:
            self._handlers.append(handler)

    def emit(
        self,
        type: str,
        stage: Optional[str] = None,
        **detail: Any,
    ) -> None:
        event = Event(type=type, stage=stage, detail=detail)
        record = event.as_dict()
        with self._lock:
            if len(self._history) < self._history_limit:
                self._history.append(deepcopy(record))
            handlers = list(self._handlers)
        for handler in handlers:
            try:
                handler(deepcopy(record))
            except Exception:
                with self._lock:
                    self._subscriber_failures += 1

    def snapshot(self) -> List[Dict[str, Any]]:
        """Ordered copy of the recorded events (report diagnostics)."""
        with self._lock:
            return deepcopy(self._history)

    @property
    def subscriber_failures(self) -> int:
        with self._lock:
            return self._subscriber_failures
