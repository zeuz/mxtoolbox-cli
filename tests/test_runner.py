"""run_cmd with harmless real commands (echo / sleep / a missing binary)."""

import pytest

from mailaudit.core import runner
from mailaudit.core.runner import run_cmd


@pytest.fixture(autouse=True)
def _reset_hook():
    yield
    runner.set_trace_hook(None)


def test_success_captures_stdout():
    res = run_cmd(["echo", "hello"], timeout=5)
    assert res.ok
    assert res.returncode == 0
    assert res.stdout.strip() == "hello"


def test_nonzero_exit_is_not_ok_and_does_not_raise():
    res = run_cmd(["sh", "-c", "echo oops >&2; exit 3"], timeout=5)
    assert not res.ok
    assert res.returncode == 3
    assert "oops" in res.stderr
    assert "[stderr] oops" in res.raw


def test_missing_tool_is_reported_not_raised():
    res = run_cmd(["definitely-not-a-real-binary-xyz"], timeout=5)
    assert res.not_found
    assert not res.ok
    assert "[tool not found]" in res.raw


def test_timeout_is_reported_not_raised():
    res = run_cmd(["sleep", "5"], timeout=0.3)
    assert res.timed_out
    assert not res.ok
    assert res.returncode is None
    assert "[timeout]" in res.raw


def test_arguments_are_never_interpreted_by_a_shell():
    # With shell=True this would run `echo` and then `echo pwned`.
    res = run_cmd(["echo", "a; echo pwned"], timeout=5)
    assert res.stdout.strip() == "a; echo pwned"


def test_trace_hook_receives_one_block_per_command():
    seen: list[str] = []
    runner.set_trace_hook(seen.append)
    run_cmd(["echo", "hi there"], timeout=5)
    assert len(seen) == 1
    block = seen[0]
    assert block.startswith("$ echo 'hi there'")  # shell-quoted command line
    assert "exit 0" in block
    assert "  hi there" in block                   # output is indented under the command


def test_trace_hook_reports_timeout_and_missing_tool():
    seen: list[str] = []
    runner.set_trace_hook(seen.append)
    run_cmd(["sleep", "5"], timeout=0.2)
    run_cmd(["definitely-not-a-real-binary-xyz"], timeout=5)
    assert "timeout" in seen[0]
    assert "tool not found" in seen[1]


def test_trace_note_only_fires_when_hook_set():
    seen: list[str] = []
    runner.trace_note("ignored")          # no hook installed: must not fail
    runner.set_trace_hook(seen.append)
    runner.trace_note("hello")
    assert seen == ["hello"]
