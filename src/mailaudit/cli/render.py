"""Terminal presentation with rich. Only consumes models; does not run checks."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from mailaudit.models import AuditReport, Status

_STYLE = {Status.PASS: "green", Status.WARN: "yellow", Status.FAIL: "bold red", Status.INFO: "cyan"}


def render_report(report: AuditReport, console: Console | None = None) -> None:
    console = console or Console()
    table = Table(title=f"Audit of {report.domain}", show_lines=False, expand=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Check", no_wrap=True)
    table.add_column("Summary", overflow="fold")
    for c in report.checks:
        table.add_row(f"[{_STYLE[c.status]}]{c.status.value}[/]", c.name, c.summary)
    console.print(table)
    style = _STYLE[report.overall_status]
    console.print(f"Overall status: [{style}]{report.overall_status.value}[/]")
