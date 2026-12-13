"""Safe subprocess execution. `run_cmd` never raises."""

from __future__ import annotations

import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class CmdResult:
    args: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    not_found: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.not_found

    @property
    def raw(self) -> str:
        """Combined output for a CheckResult's `raw_output`."""
        parts = [f"$ {' '.join(self.args)}"]
        if self.stdout:
            parts.append(self.stdout.rstrip())
        if self.stderr:
            parts.append(f"[stderr] {self.stderr.rstrip()}")
        if self.timed_out:
            parts.append("[timeout]")
        if self.not_found:
            parts.append("[tool not found]")
        if self.error:
            parts.append(f"[error] {self.error}")
        return "\n".join(parts)


# Optional trace hook (installed by the CLI with --verbose; core knows nothing about presentation).
_trace_hook: Callable[[str], None] | None = None


def set_trace_hook(hook: Callable[[str], None] | None) -> None:
    global _trace_hook
    _trace_hook = hook


def trace_note(text: str) -> None:
    """Emit a trace line for operations that are not subprocesses (e.g. checkdmarc)."""
    if _trace_hook:
        _trace_hook(text)


def run_cmd(args: list[str], timeout: float) -> CmdResult:
    """Run `args` (list; never a shell) with a hard timeout, capturing stdout/stderr."""
    start = time.monotonic()
    result = _run(args, timeout)
    if _trace_hook:
        _trace_hook(_format_trace(result, time.monotonic() - start))
    return result


def _format_trace(res: CmdResult, elapsed: float) -> str:
    """A single block (printed at once so it does not interleave with other threads)."""
    if res.timed_out:
        outcome = "timeout"
    elif res.not_found:
        outcome = "tool not found"
    elif res.error:
        outcome = f"error: {res.error}"
    else:
        outcome = f"exit {res.returncode}"
    lines = [f"$ {shlex.join(res.args)}   [{outcome}, {elapsed:.2f}s]"]
    for label, text in (("", res.stdout), ("[stderr] ", res.stderr)):
        lines += [f"  {label}{ln}" for ln in text.rstrip().splitlines()]
    return "\n".join(lines)


def _run(args: list[str], timeout: float) -> CmdResult:
    argv = tuple(args)
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        return CmdResult(
            argv,
            None,
            stdout=_to_text(exc.stdout),
            stderr=_to_text(exc.stderr),
            timed_out=True,
        )
    except FileNotFoundError:
        return CmdResult(argv, None, not_found=True)
    except OSError as exc:  # permissions, etc.
        return CmdResult(argv, None, error=str(exc))
    return CmdResult(argv, proc.returncode, proc.stdout, proc.stderr)


def _to_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value.decode(errors="replace") if isinstance(value, bytes) else value
