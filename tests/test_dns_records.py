from mailaudit.core.checks import dns_records as dr
from mailaudit.models import Status
from tests.conftest import lines_of, make_cmd


def patch(monkeypatch, fake_dig, table, ptr=None, failing=None):
    """Patch dig_short and dig_ptr. `ptr` maps ip -> stdout of `dig -x`."""
    ptr = ptr or {}
    fake = fake_dig(table, failing=failing)
    monkeypatch.setattr(dr, "dig_short", fake)

    def dig_ptr(ip):
        if ip not in ptr:
            return make_cmd(), []
        return make_cmd(ptr[ip]), lines_of(ptr[ip])

    monkeypatch.setattr(dr, "dig_ptr", dig_ptr)
    return fake


MX_TABLE = {
    ("MX", "example.com"): "20 mx2.example.com.\n10 mx1.example.com.\n",
    ("A", "mx1.example.com"): "192.0.2.1\n",
    ("A", "mx2.example.com"): "192.0.2.2\n",
    ("AAAA", "mx1.example.com"): "2001:db8::1\n",
}


# ---- resolve_mx --------------------------------------------------------------------------

def test_resolve_mx_sorts_by_preference_and_collects_ips(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, MX_TABLE)
    look = dr.resolve_mx("example.com")
    assert [h.hostname for h in look.hosts] == ["mx1.example.com", "mx2.example.com"]
    assert look.hosts[0].ipv4 == ["192.0.2.1"]
    assert look.hosts[0].ipv6 == ["2001:db8::1"]
    assert look.null_mx is False


def test_resolve_mx_detects_null_mx(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {("MX", "example.com"): "0 .\n"})
    look = dr.resolve_mx("example.com")
    assert look.null_mx is True
    assert look.hosts == []


def test_resolve_mx_ignores_malformed_lines(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {("MX", "example.com"): "garbage\nx mx.example.com.\n"})
    assert dr.resolve_mx("example.com").hosts == []


# ---- check_mx ----------------------------------------------------------------------------

def test_check_mx_pass(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, MX_TABLE)
    res = dr.check_mx("example.com")
    assert res.status is Status.PASS
    assert "2 MX" in res.summary


def test_check_mx_null_mx_is_info(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {("MX", "example.com"): "0 .\n"})
    assert dr.check_mx("example.com").status is Status.INFO


def test_check_mx_without_records_is_warn(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {})
    assert dr.check_mx("example.com").status is Status.WARN


def test_check_mx_query_failure_is_info(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {}, failing={("MX", "example.com")})
    assert dr.check_mx("example.com").status is Status.INFO


def test_check_mx_host_without_address_is_fail(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {("MX", "example.com"): "10 ghost.example.com.\n"})
    res = dr.check_mx("example.com")
    assert res.status is Status.FAIL
    assert "ghost.example.com" in res.summary


# ---- check_fcrdns ------------------------------------------------------------------------

def test_fcrdns_pass_when_ptr_resolves_back(monkeypatch, fake_dig):
    table = {
        ("MX", "example.com"): "10 mx1.example.com.\n",
        ("A", "mx1.example.com"): "192.0.2.1\n",
    }
    patch(monkeypatch, fake_dig, table, ptr={"192.0.2.1": "mx1.example.com.\n"})
    res = dr.check_fcrdns("example.com")
    assert res.status is Status.PASS
    entry = res.details["entries"][0]
    assert entry["forward_confirmed"] is True
    assert entry["ptr_matches_mx"] is True


def test_fcrdns_pass_even_if_ptr_differs_from_mx_name(monkeypatch, fake_dig):
    # The PTR does not have to equal the MX hostname; only forward confirmation matters.
    table = {
        ("MX", "example.com"): "10 mx1.example.com.\n",
        ("A", "mx1.example.com"): "192.0.2.1\n",
        ("A", "host.provider.net"): "192.0.2.1\n",
    }
    patch(monkeypatch, fake_dig, table, ptr={"192.0.2.1": "host.provider.net.\n"})
    res = dr.check_fcrdns("example.com")
    assert res.status is Status.PASS
    assert res.details["entries"][0]["ptr_matches_mx"] is False


def test_fcrdns_fail_when_ptr_resolves_elsewhere(monkeypatch, fake_dig):
    table = {
        ("MX", "example.com"): "10 mx1.example.com.\n",
        ("A", "mx1.example.com"): "192.0.2.1\n",
        ("A", "liar.example.net"): "203.0.113.9\n",   # forward lookup does NOT return the IP
    }
    patch(monkeypatch, fake_dig, table, ptr={"192.0.2.1": "liar.example.net.\n"})
    res = dr.check_fcrdns("example.com")
    assert res.status is Status.FAIL
    assert "192.0.2.1" in res.summary


def test_fcrdns_fail_when_no_ptr(monkeypatch, fake_dig):
    table = {
        ("MX", "example.com"): "10 mx1.example.com.\n",
        ("A", "mx1.example.com"): "192.0.2.1\n",
    }
    patch(monkeypatch, fake_dig, table)  # no PTR at all
    assert dr.check_fcrdns("example.com").status is Status.FAIL


def test_fcrdns_checks_ipv6_with_aaaa(monkeypatch, fake_dig):
    table = {
        ("MX", "example.com"): "10 mx1.example.com.\n",
        ("AAAA", "mx1.example.com"): "2001:db8::1\n",
    }
    fake = patch(monkeypatch, fake_dig, table, ptr={"2001:db8::1": "mx1.example.com.\n"})
    res = dr.check_fcrdns("example.com")
    assert res.status is Status.PASS
    assert ("AAAA", "mx1.example.com") in fake.calls


def test_fcrdns_without_mx_ips_is_info(monkeypatch, fake_dig):
    patch(monkeypatch, fake_dig, {("MX", "example.com"): "0 .\n"})
    assert dr.check_fcrdns("example.com").status is Status.INFO


def test_fcrdns_reuses_a_given_lookup_without_new_mx_query(monkeypatch, fake_dig):
    fake = patch(monkeypatch, fake_dig, MX_TABLE)
    look = dr.resolve_mx("example.com")
    fake.calls.clear()
    dr.check_mx("example.com", look)
    assert ("MX", "example.com") not in fake.calls


# ---- check_dns_records -------------------------------------------------------------------

def test_dns_records_collects_all_types(monkeypatch, fake_dig):
    table = {
        ("A", "example.com"): "192.0.2.1\nalias.example.com.\n",   # CNAME hop is dropped
        ("AAAA", "example.com"): "2001:db8::1\n",
        ("NS", "example.com"): "ns1.example.com.\n",
        ("TXT", "example.com"): '"v=spf1 -all"\n',
    }
    patch(monkeypatch, fake_dig, table)
    res = dr.check_dns_records("example.com")
    assert res.status is Status.INFO
    assert res.details["A"] == ["192.0.2.1"]
    assert res.details["AAAA"] == ["2001:db8::1"]
    assert res.details["NS"] == ["ns1.example.com."]
    assert res.details["TXT"] == ['"v=spf1 -all"']


def test_dns_records_all_queries_failing_says_so(monkeypatch, fake_dig):
    failing = {(t, "example.com") for t in ("A", "AAAA", "NS", "TXT")}
    patch(monkeypatch, fake_dig, {}, failing=failing)
    res = dr.check_dns_records("example.com")
    assert res.status is Status.INFO
    assert "Could not query DNS" in res.summary
