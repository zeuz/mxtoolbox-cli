"""Shared helpers. No test touches the network or runs real external tools."""

from __future__ import annotations

import pytest

from mailaudit.core.runner import CmdResult


def make_cmd(stdout: str = "", *, returncode: int | None = 0, stderr: str = "",
             timed_out: bool = False, not_found: bool = False,
             args: tuple[str, ...] = ("fake",)) -> CmdResult:
    return CmdResult(args, returncode, stdout, stderr, timed_out=timed_out, not_found=not_found)


def lines_of(stdout: str) -> list[str]:
    return [ln.strip() for ln in stdout.splitlines() if ln.strip()]


@pytest.fixture
def fake_dig():
    """Build a `dig_short` replacement from a {(rtype, name): stdout} table.

    Unknown queries answer with an empty, successful result (like NXDOMAIN with +short).
    The returned function records every call in `.calls`.
    """

    def build(table: dict[tuple[str, str], str], *, failing: set[tuple[str, str]] | None = None):
        failing = failing or set()
        calls: list[tuple[str, str]] = []

        def dig_short(name: str, rtype: str):
            calls.append((rtype, name))
            if (rtype, name) in failing:
                return make_cmd(returncode=None, timed_out=True), []
            out = table.get((rtype, name), "")
            return make_cmd(out), lines_of(out)

        dig_short.calls = calls  # type: ignore[attr-defined]
        return dig_short

    return build
