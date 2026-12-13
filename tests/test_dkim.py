import pytest

from mailaudit.core.checks import dkim
from mailaudit.models import Status
from tests.conftest import lines_of, make_cmd

NAME = "google._domainkey.example.com"


def patch(monkeypatch, stdout=None, failing=False):
    def dig_short(name, rtype):
        assert (name, rtype) == (NAME, "TXT")
        if failing:
            return make_cmd(returncode=None, timed_out=True), []
        return make_cmd(stdout or ""), lines_of(stdout or "")

    monkeypatch.setattr(dkim, "dig_short", dig_short)


def test_valid_record_is_pass(monkeypatch):
    patch(monkeypatch, '"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB"\n')
    res = dkim.check_dkim("example.com", "google")
    assert res.status is Status.PASS
    assert res.details["tags"]["k"] == "rsa"


def test_record_split_in_several_txt_chunks_is_joined(monkeypatch):
    patch(monkeypatch, '"v=DKIM1; k=rsa; p=AAAA" "BBBB" "CCCC"\n')
    res = dkim.check_dkim("example.com", "google")
    assert res.status is Status.PASS
    assert res.details["tags"]["p"] == "AAAABBBBCCCC"


def test_cname_hop_before_txt_is_ignored(monkeypatch):
    patch(monkeypatch, 'selector.provider.net.\n"v=DKIM1; p=KEY123"\n')
    assert dkim.check_dkim("example.com", "google").status is Status.PASS


def test_empty_public_key_means_revoked_and_fails(monkeypatch):
    patch(monkeypatch, '"v=DKIM1; k=rsa; p="\n')
    res = dkim.check_dkim("example.com", "google")
    assert res.status is Status.FAIL
    assert "revoked" in res.summary


def test_missing_record_is_fail(monkeypatch):
    patch(monkeypatch, "")
    assert dkim.check_dkim("example.com", "google").status is Status.FAIL


def test_txt_that_is_not_dkim_is_fail(monkeypatch):
    patch(monkeypatch, '"v=spf1 -all"\n')
    assert dkim.check_dkim("example.com", "google").status is Status.FAIL


def test_dig_failure_is_info_not_fail(monkeypatch):
    patch(monkeypatch, failing=True)
    assert dkim.check_dkim("example.com", "google").status is Status.INFO


@pytest.mark.parametrize("selector", ["", "-x", "a b", "a;b", "a/../b", "x" * 80])
def test_invalid_selector_is_rejected_without_querying(monkeypatch, selector):
    def boom(*a, **k):
        raise AssertionError("dig must not be called for an invalid selector")

    monkeypatch.setattr(dkim, "dig_short", boom)
    assert dkim.check_dkim("example.com", selector).status is Status.INFO
