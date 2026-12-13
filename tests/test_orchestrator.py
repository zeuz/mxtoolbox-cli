import pytest

from mailaudit.core import orchestrator as orch
from mailaudit.core.checks import dkim, dns_records, mail_auth, rbl, smtp
from mailaudit.core.validation import InvalidDomain
from mailaudit.models import CheckResult, Status


def ok(name="ok"):
    return CheckResult(name=name, status=Status.PASS, summary="fine")


@pytest.fixture
def stubbed(monkeypatch):
    """Stub every check; returns the dict of recorded calls."""
    calls: dict[str, object] = {}

    def fake_mail_auth(domain, tls=True):
        calls["mail_auth"] = (domain, tls)
        return [ok("Mail")]

    def fake_rbl(look, zones=None):
        calls["rbl_zones"] = zones
        return ok("RBL")

    monkeypatch.setattr(mail_auth, "check_mail_auth", fake_mail_auth)
    monkeypatch.setattr(dns_records, "check_dns_records", lambda d: ok("DNS"))
    monkeypatch.setattr(dns_records, "resolve_mx", lambda d: object())
    monkeypatch.setattr(dns_records, "check_mx", lambda d, look=None: ok("MX"))
    monkeypatch.setattr(dns_records, "check_fcrdns", lambda d, look=None: ok("FCrDNS"))
    monkeypatch.setattr(rbl, "check_rbl", fake_rbl)
    monkeypatch.setattr(smtp, "check_smtp", lambda d, look: [ok("SMTP")])
    monkeypatch.setattr(dkim, "check_dkim", lambda d, sel: ok(f"DKIM {sel}"))
    return calls


def names(report):
    return [c.name for c in report.checks]


def test_runs_all_checks_and_normalizes_domain(stubbed):
    report = orch.run_audit("Example.COM.")
    assert report.domain == "example.com"
    assert set(names(report)) == {"Mail", "DNS", "MX", "FCrDNS", "RBL", "SMTP"}


def test_dkim_only_runs_when_a_selector_is_given(stubbed):
    assert not any(n.startswith("DKIM") for n in names(orch.run_audit("example.com")))
    assert "DKIM google" in names(orch.run_audit("example.com", dkim_selector="google"))


def test_no_smtp_flag_skips_smtp(stubbed):
    assert "SMTP" not in names(orch.run_audit("example.com", run_smtp=False))


def test_options_are_forwarded(stubbed):
    orch.run_audit("example.com", check_mx_tls=False, rbl_zones=["a.test"])
    assert stubbed["mail_auth"] == ("example.com", False)
    assert stubbed["rbl_zones"] == ["a.test"]


def test_invalid_domain_raises_before_running_anything(stubbed):
    with pytest.raises(InvalidDomain):
        orch.run_audit("-evil.com")
    assert "mail_auth" not in stubbed


def test_a_crashing_check_becomes_info_and_does_not_break_the_audit(stubbed, monkeypatch):
    def boom(domain, tls=True):
        raise RuntimeError("checkdmarc exploded")

    monkeypatch.setattr(mail_auth, "check_mail_auth", boom)
    report = orch.run_audit("example.com")
    crashed = [c for c in report.checks if c.name == "Email auth (checkdmarc)"]
    assert len(crashed) == 1
    assert crashed[0].status is Status.INFO
    assert "RuntimeError" in crashed[0].summary
    assert "DNS" in names(report)          # the rest still ran
    assert report.exit_code == 0           # a crash is INFO, never FAIL


def test_a_crash_inside_the_mx_pipeline_is_isolated_too(stubbed, monkeypatch):
    def boom(look, zones=None):
        raise ValueError("bad rbl")

    monkeypatch.setattr(rbl, "check_rbl", boom)
    report = orch.run_audit("example.com")
    assert any(c.name == "RBL" and c.status is Status.INFO for c in report.checks)
    assert "SMTP" in names(report)


def test_mx_is_resolved_only_once(stubbed, monkeypatch):
    count = {"n": 0}

    def resolve(domain):
        count["n"] += 1
        return object()

    monkeypatch.setattr(dns_records, "resolve_mx", resolve)
    orch.run_audit("example.com")
    assert count["n"] == 1
