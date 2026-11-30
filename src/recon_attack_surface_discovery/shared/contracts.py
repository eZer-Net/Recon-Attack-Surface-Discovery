"""Structural contracts used by stage adapters and process infrastructure."""
from typing import Any, Callable, Iterable, Optional, Protocol


class ProgressSink(Protocol):
    """A consumer of progress messages, independent of the console."""
    def update(self, message: str) -> None: ...


class StageBlock(ProgressSink, Protocol):
    def open(self) -> None: ...
    def close(self, lines: Optional[Iterable[Any]] = None, *, keep_last_progress: bool = True) -> None: ...


BlockFactory = Callable[[str, Iterable[Any]], StageBlock]
BlockWriter = Callable[[str, Iterable[Any]], None]


class ConsolePort(Protocol):
    """Input and presentation operations required by legacy CLI services."""
    success_mark: str
    error_mark: str
    sub_indent: str

    def write(self, title: str, lines: Iterable[Any]) -> None: ...
    def param(self, name: str, value: Any) -> Any: ...
    def section(self, title: str) -> Any: ...
    def prompt(self, title: str, default: Any = None) -> str: ...
    def input_error(self, message: str) -> None: ...
