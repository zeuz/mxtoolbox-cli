"""CLI layer: argument parsing and presentation only. The logic lives in `core/`."""

from __future__ import annotations

import logging
import threading
import warnings
from pathlib import Path
from typing import Optional

# dnspython imports obsolete DSA algorithms and cryptography warns on stderr (noise).
warnings.filterwarnings("ignore", module=r"dns\..*")
# checkdmarc findings already appear in the result; its logs only pollute stderr.
logging.getLogger("checkdmarc").setLevel(logging.CRITICAL)

import typer  # noqa: E402
from rich.console import Console  # noqa: E402

from mailaudit import config  # noqa: E402
from mailaudit.cli.render import render_report  # noqa: E402
from mailaudit.core.orchestrator import run_audit  # noqa: E402
from mailaudit.core.runner import set_trace_hook  # noqa: E402
from mailaudit.core.validation import InvalidDomain  # noqa: E402

app = typer.Typer(add_completion=False, no_args_is_help=True, help="DNS and email audit.")


@app.callback()
def _root() -> None:
    """DNS and email audit."""


@app.command()
def audit(
    domain: str = typer.Argument(..., help="Domain to audit, e.g. example.com"),
    json_output: bool = typer.Option(False, "--json", help="JSON output (stdout only)"),
    dkim_selector: Optional[str] = typer.Option(None, "--dkim-selector", help="DKIM selector to validate"),
    rbl_file: Optional[Path] = typer.Option(None, "--rbl-file", help="File with RBL zones (one per line)"),
    no_mx_tls: bool = typer.Option(False, "--no-mx-tls", help="Do not test STARTTLS via checkdmarc"),
    no_smtp: bool = typer.Option(False, "--no-smtp", help="Skip the SMTP tests with swaks"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Live trace of every command and its output"),
) -> None:
    """Audit a domain's DNS, email authentication, RBLs and SMTP.

    Exit code: 0 = PASS/WARN/INFO, 1 = any FAIL, 2 = invalid input.
    """
    try:
        zones = config.load_rbls(rbl_file) if rbl_file else None
    except OSError as exc:
        typer.echo(f"Could not read {rbl_file}: {exc}", err=True)
        raise typer.Exit(2)
    if verbose:
        _enable_trace()
    try:
        report = run_audit(
            domain, dkim_selector=dkim_selector, check_mx_tls=not no_mx_tls,
            rbl_zones=zones, run_smtp=not no_smtp,
        )
    except InvalidDomain as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2)
    if verbose:
        set_trace_hook(None)
        typer.echo("\n=== Report ===", err=json_output)
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        render_report(report)
    raise typer.Exit(report.exit_code)


def _enable_trace() -> None:
    """Live trace to stderr (so `--json` stays pure JSON on stdout)."""
    lock = threading.Lock()
    console = Console(stderr=True, highlight=False, markup=False)

    def hook(text: str) -> None:
        with lock:  # one whole block per command, even when they run in parallel
            console.print(text)

    typer.echo("=== Execution trace (commands and output) ===", err=True)
    set_trace_hook(hook)
