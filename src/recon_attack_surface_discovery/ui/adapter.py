"""Console implementation of the shared presentation port."""
from typing import Any, Iterable
from recon_attack_surface_discovery import ui


class ConsoleAdapter:
    success_mark = ui.CHECK_MARK
    error_mark = ui.CROSS_MARK
    sub_indent = ui.SUB_CONTENT_GAP

    def write(self, title: str, lines: Iterable[Any]) -> None:
        ui.print_block(title, list(lines))

    def param(self, name: str, value: Any) -> Any:
        return ui.Param(name, value)

    def section(self, title: str) -> Any:
        return ui.Section(title)

    def prompt(self, title: str, default: Any = None) -> str:
        return ui.prompt_line(ui.format_prompt(title, default))

    def input_error(self, message: str) -> None:
        ui.input_error(message)
