import json

import pytest
from typer.testing import CliRunner

from mailaudit import config
from mailaudit.cli import main
from mailaudit.core import runner
from mailaudit.core.validation import InvalidDomain
from mailaudit.models import AuditReport, CheckResult, Status

cli = CliRunner()


def report(*statuses: Status) -> AuditReport:
    return AuditReport(
        domain="example.com",
        checks=[CheckResult(name=f"c{i}", status=s, summary=f"summary {i}")
                for i, s in enumerate(statuses)],
    )


@pytest.fixture
def stub_audit(monkeypatch):
    """Replace run_audit; returns the kwargs it was called with."""
    seen: dict = {}
    state = {"report": report(Status.PASS)}

    def fake(domain, **kwargs):
        seen["domain"] = domain
        seen.update(kwargs)
        if domain.startswith("-"):
            raise InvalidDomain(f"Invalid domain: {domain!r}")
        return state["report"]

    monkeypatch.setattr(main, "run_audit", fake)
    seen["_state"] = state
    yield seen
    runner.set_trace_hook(None)


def invoke(*args):
    return cli.invoke(main.app, ["audit", *args])


def test_json_output_is_valid_json_with_overall_status(stub_audit):
    stub_audit["_state"]["report"] = report(Status.PASS, Status.WARN)
    res = invoke("example.com", "--json")
    data = json.loads(res.stdout)
    assert data["overall_status"] == "WARN"
    assert [c["name"] for c in data["checks"]] == ["c0", "c1"]
    assert res.exit_code == 0


def test_table_output_shows_checks_and_overall_status(stub_audit):
    stub_audit["_state"]["report"] = report(Status.PASS, Status.WARN)
    res = invoke("example.com")
    assert res.exit_code == 0
    assert "Audit of example.com" in res.stdout
    assert "summary 0" in res.stdout and "summary 1" in res.stdout
    assert "Overall status: WARN" in res.stdout


@pytest.mark.parametrize("statuses, code", [
    ((Status.PASS,), 0),
    ((Status.WARN,), 0),
    ((Status.INFO,), 0),
    ((Status.PASS, Status.FAIL), 1),
])
def test_exit_code_follows_overall_status(stub_audit, statuses, code):
    stub_audit["_state"]["report"] = report(*statuses)
    assert invoke("example.com", "--json").exit_code == code


def test_invalid_domain_exits_2_with_message_on_stderr(stub_audit):
    res = invoke("--", "-evil.com")
    assert res.exit_code == 2
    assert "Invalid domain" in res.stderr
    assert res.stdout == ""


def test_unreadable_rbl_file_exits_2(stub_audit, tmp_path):
    res = invoke("example.com", "--rbl-file", str(tmp_path / "missing.txt"))
    assert res.exit_code == 2
    assert "Could not read" in res.stderr
    assert "domain" not in stub_audit        # the audit never started


def test_options_are_forwarded_to_run_audit(stub_audit, tmp_path):
    rbls = tmp_path / "rbls.txt"
    rbls.write_text("one.test\n# comment\n\ntwo.test  # trailing\n")
    invoke("example.com", "--dkim-selector", "google", "--no-mx-tls", "--no-smtp",
           "--rbl-file", str(rbls), "--json")
    assert stub_audit["dkim_selector"] == "google"
    assert stub_audit["check_mx_tls"] is False
    assert stub_audit["run_smtp"] is False
    assert stub_audit["rbl_zones"] == ["one.test", "two.test"]


def test_defaults_enable_everything(stub_audit):
    invoke("example.com", "--json")
    assert stub_audit["dkim_selector"] is None
    assert stub_audit["check_mx_tls"] is True
    assert stub_audit["run_smtp"] is True
    assert stub_audit["rbl_zones"] is None


def test_verbose_prints_trace_then_report_and_keeps_json_clean(monkeypatch, stub_audit):
    def fake(domain, **kwargs):
        runner.trace_note("$ dig +short A example.com   [exit 0, 0.01s]")
        return report(Status.PASS)

    monkeypatch.setattr(main, "run_audit", fake)
    res = invoke("example.com", "--json", "-v")
    assert json.loads(res.stdout)["domain"] == "example.com"   # stdout stays pure JSON
    assert "Execution trace" in res.stderr
    assert "$ dig +short A example.com" in res.stderr
    assert "=== Report ===" in res.stderr


def test_verbose_table_mode_puts_trace_before_report(monkeypatch, stub_audit):
    def fake(domain, **kwargs):
        runner.trace_note("$ swaks --server mx.example.com")
        return report(Status.PASS)

    monkeypatch.setattr(main, "run_audit", fake)
    out = invoke("example.com", "-v").output
    assert out.index("Execution trace") < out.index("$ swaks") < out.index("=== Report ===")
    assert out.index("=== Report ===") < out.index("Audit of example.com")


def test_trace_hook_is_removed_after_the_audit(stub_audit):
    invoke("example.com", "-v", "--json")
    assert runner._trace_hook is None


def test_no_args_shows_help():
    res = cli.invoke(main.app, [])
    assert "Usage" in res.output


# ---- config.load_rbls --------------------------------------------------------------------

def test_load_rbls_defaults_when_no_file():
    assert config.load_rbls() == list(config.DEFAULT_RBLS)


def test_load_rbls_ignores_comments_and_blank_lines(tmp_path):
    f = tmp_path / "z.txt"
    f.write_text("# header\n\n a.test \nb.test # inline\n")
    assert config.load_rbls(f) == ["a.test", "b.test"]
