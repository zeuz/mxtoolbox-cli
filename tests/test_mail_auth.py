"""Mapping checkdmarc's result dict into CheckResults (no checkdmarc call, no network)."""

from mailaudit.core.checks import mail_auth
from mailaudit.models import Status


def by_name(results):
    return {r.name: r for r in results}


def good_data(**over):
    data = {
        "dnssec": True,
        "spf": {"record": "v=spf1 -all", "valid": True, "dns_lookups": 0, "warnings": [],
                "parsed": {"all": "fail"}},
        "dmarc": {"record": "v=DMARC1; p=reject; rua=mailto:a@example.com", "valid": True,
                  "warnings": [], "tags": {"p": {"value": "reject"}}},
        "mta_sts": {"valid": True, "policy": {"mode": "enforce"}},
        "mx": {"hosts": [{"hostname": "mx.example.com", "starttls": True, "tls": True}]},
    }
    data.update(over)
    return data


def test_everything_good_is_all_pass():
    res = by_name(mail_auth.map_results(good_data()))
    assert {r.status for r in res.values()} == {Status.PASS}
    assert set(res) == {"DNSSEC", "SPF", "DMARC", "MTA-STS", "MX STARTTLS (checkdmarc)"}


# ---- DNSSEC ------------------------------------------------------------------------------

def test_dnssec_false_is_warn():
    res = by_name(mail_auth.map_results(good_data(dnssec=False)))
    assert res["DNSSEC"].status is Status.WARN


# ---- SPF ---------------------------------------------------------------------------------

def spf_status(spf):
    return by_name(mail_auth.map_results(good_data(spf=spf)))["SPF"]


def test_spf_missing_is_fail():
    assert spf_status({"error": "No SPF record found"}).status is Status.FAIL
    assert spf_status({}).status is Status.FAIL


def test_spf_softfail_is_warn():
    r = spf_status({"record": "v=spf1 ~all", "parsed": {"all": "softfail"}})
    assert r.status is Status.WARN
    assert "~all" in r.summary


def test_spf_neutral_is_warn():
    assert spf_status({"record": "v=spf1 ?all", "parsed": {"all": "neutral"}}).status is Status.WARN


def test_spf_plus_all_is_fail():
    r = spf_status({"record": "v=spf1 +all", "parsed": {"all": "pass"}})
    assert r.status is Status.FAIL
    assert "+all" in r.summary


def test_spf_with_warnings_is_warn():
    r = spf_status({"record": "v=spf1 -all", "parsed": {"all": "fail"}, "warnings": ["too many lookups"]})
    assert r.status is Status.WARN
    assert "too many lookups" in r.summary


# ---- DMARC -------------------------------------------------------------------------------

def dmarc_status(dmarc):
    return by_name(mail_auth.map_results(good_data(dmarc=dmarc)))["DMARC"]


def test_dmarc_missing_is_fail():
    assert dmarc_status({"error": "No DMARC record"}).status is Status.FAIL


def test_dmarc_p_none_is_warn():
    r = dmarc_status({"record": "v=DMARC1; p=none", "tags": {"p": {"value": "none"}}})
    assert r.status is Status.WARN
    assert "p=none" in r.summary


def test_dmarc_enforcing_with_warnings_is_warn_but_names_policy():
    r = dmarc_status({"record": "v=DMARC1; p=reject", "tags": {"p": {"value": "reject"}},
                      "warnings": ["rua tag not found"]})
    assert r.status is Status.WARN
    assert "p=reject" in r.summary
    assert "rua tag not found" in r.summary


def test_dmarc_quarantine_without_warnings_is_pass():
    r = dmarc_status({"record": "v=DMARC1; p=quarantine", "tags": {"p": {"value": "quarantine"}}})
    assert r.status is Status.PASS


# ---- MTA-STS / BIMI ----------------------------------------------------------------------

def test_mta_sts_not_configured_is_info():
    r = by_name(mail_auth.map_results(good_data(mta_sts={"valid": False, "error": "no record"})))
    assert r["MTA-STS"].status is Status.INFO


def test_mta_sts_present_but_invalid_is_fail():
    r = by_name(mail_auth.map_results(good_data(mta_sts={"valid": False, "record": "v=STSv1; id=1",
                                                          "error": "policy unreachable"})))
    assert r["MTA-STS"].status is Status.FAIL


def test_bimi_only_reported_when_checkdmarc_returned_it():
    assert "BIMI" not in by_name(mail_auth.map_results(good_data()))
    r = by_name(mail_auth.map_results(good_data(bimi={"valid": False, "error": "does not exist"})))
    assert r["BIMI"].status is Status.INFO


def test_bimi_invalid_record_is_warn_and_valid_is_pass():
    bad = by_name(mail_auth.map_results(good_data(bimi={"record": "v=BIMI1", "valid": False})))
    ok = by_name(mail_auth.map_results(good_data(bimi={"record": "v=BIMI1", "valid": True})))
    assert bad["BIMI"].status is Status.WARN
    assert ok["BIMI"].status is Status.PASS


# ---- MX STARTTLS -------------------------------------------------------------------------

def mx_status(hosts):
    return by_name(mail_auth.map_results(good_data(mx={"hosts": hosts})))["MX STARTTLS (checkdmarc)"]


def test_mx_without_starttls_is_fail():
    r = mx_status([{"hostname": "a.example.com", "starttls": True},
                   {"hostname": "b.example.com", "starttls": False}])
    assert r.status is Status.FAIL
    assert "b.example.com" in r.summary


def test_mx_connection_errors_are_inconclusive_info():
    r = mx_status([{"hostname": "a.example.com", "starttls": None, "error": "timed out"}])
    assert r.status is Status.INFO
    assert "port 25" in r.summary


def test_mx_no_hosts_is_info():
    assert mx_status([]).status is Status.INFO


def test_mx_tls_check_can_be_disabled():
    res = by_name(mail_auth.map_results(good_data(), check_mx_tls=False))
    assert "MX STARTTLS (checkdmarc)" not in res


def test_missing_sections_do_not_crash():
    res = mail_auth.map_results({}, check_mx_tls=True)
    assert len(res) >= 4
    assert all(r.status in Status for r in res)


# ---- wiring ------------------------------------------------------------------------------

def test_check_mail_auth_passes_options_to_checkdmarc(monkeypatch):
    seen = {}

    def fake_run(domain, check_mx_tls=True):
        seen.update(domain=domain, check_mx_tls=check_mx_tls)
        return good_data()

    monkeypatch.setattr(mail_auth, "run_checkdmarc", fake_run)
    mail_auth.check_mail_auth("example.com", check_mx_tls=False)
    assert seen == {"domain": "example.com", "check_mx_tls": False}
