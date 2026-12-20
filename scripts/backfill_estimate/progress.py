from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager


class Ui:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._console = None
        if enabled:
            from rich.console import Console  # noqa: PLC0415

            self._console = Console(stderr=True)

    def line(self, msg: str) -> None:
        if self.enabled:
            self._console.print(msg)

    def cached(self, phase: str) -> None:
        self.line(f"[dim]{phase}: cached[/dim]")

    @contextmanager
    def scan_bar(self):
        if not self.enabled:
            yield lambda _percent: None
            return
        from rich.progress import (  # noqa: PLC0415
            BarColumn,
            Progress,
            TaskProgressColumn,
            TextColumn,
            TimeRemainingColumn,
        )

        with Progress(
            TextColumn("[bold]Scan"),
            BarColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=self._console,
        ) as prog:
            task = prog.add_task("scan", total=100.0)

            def update(percent: float) -> None:
                prog.update(task, completed=percent)

            yield update

    @contextmanager
    def spinner(self, msg: str):
        if not self.enabled:
            yield
            return
        with self._console.status(msg):
            yield


def make_ui(enabled: bool) -> Ui:
    return Ui(enabled)


ProgressCb = Callable[[float], None]
