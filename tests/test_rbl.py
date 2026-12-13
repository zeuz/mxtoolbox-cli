import pytest

from mailaudit.core.checks import rbl
from mailaudit.core.checks.dns_records import MxHost, MxLookup
from mailaudit.models import Status
from tests.conftest import make_cmd


# ---- classify: the heart of RBL interpretation -------------------------------------------

def test_classify_listed():
    assert rbl.classify(True, ["127.0.0.2"]) == ("listed", ["127.0.0.2"])


def test_classify_listed_with_multiple_return_codes():
    state, answers = rbl.classify(True, ["127.0.0.2", "127.0.0.10"])
    assert state == "listed"
    assert answers == ["127.0.0.2", "127.0.0.10"]


@pytest.mark.parametrize("code", ["127.255.255.252", "127.255.255.254", "127.255.255.255"])
def test_classify_refused_query_is_not_a_listing(code):
    # e.g. Spamhaus refusing public resolvers must NEVER count as "listed"
    assert rbl.classify(True, [code])[0] == "blocked"


def test_classify_blocked_wins_over_listed_when_mixed():
    assert rbl.classify(True, ["127.0.0.2", "127.255.255.254"])[0] == "blocked"


def test_classify_empty_is_clean():
    assert rbl.classify(True, []) == ("clean", [])


def test_classify_ignores_non_127_answers():
    # e.g. a wildcard answer pointing to a public IP is not a listing
    assert rbl.classify(True, ["93.184.216.34"]) == ("clean", [])


def test_classify_failed_query_is_error():
    assert rbl.classify(False, []) == ("error", [])
    assert rbl.classify(False, ["127.0.0.2"]) == ("error", [])  # failure wins over stale output


# ---- check_rbl ---------------------------------------------------------------------------

def lookup(*hosts: MxHost) -> MxLookup:
    return MxLookup(list(hosts), False, make_cmd())


MX = MxHost("mx.example.com", 10, ipv4=["44.210.166.32"], ipv6=["2001:db8::1"])


def patch_dig(monkeypatch, fake_dig, table, failing=None):
    fake = fake_dig(table, failing=failing)
    monkeypatch.setattr(rbl, "dig_short", fake)
    return fake


def test_query_name_is_reversed_ip_plus_zone(monkeypatch, fake_dig):
    fake = patch_dig(monkeypatch, fake_dig, {})
    rbl.check_rbl(lookup(MX), ["dnsbl.dronebl.org"])
    assert fake.calls == [("A", "32.166.210.44.dnsbl.dronebl.org")]


def test_all_clean_is_pass(monkeypatch, fake_dig):
    patch_dig(monkeypatch, fake_dig, {})
    res = rbl.check_rbl(lookup(MX), ["a.test", "b.test", "c.test"])
    assert res.status is Status.PASS
    assert "3/3" in res.summary
    assert res.details["listed"] == []


def test_listed_is_fail_and_names_ip_and_zone(monkeypatch, fake_dig):
    patch_dig(monkeypatch, fake_dig, {("A", "32.166.210.44.bad.test"): "127.0.0.2\n"})
    res = rbl.check_rbl(lookup(MX), ["bad.test", "ok.test"])
    assert res.status is Status.FAIL
    assert "44.210.166.32 on bad.test" in res.summary
    assert res.details["listed"] == [
        {"ip": "44.210.166.32", "zone": "bad.test", "answers": ["127.0.0.2"]}
    ]


def test_refused_zone_does_not_fail_and_is_reported(monkeypatch, fake_dig):
    patch_dig(monkeypatch, fake_dig, {("A", "32.166.210.44.zen.test"): "127.255.255.254\n"})
    res = rbl.check_rbl(lookup(MX), ["zen.test", "ok.test"])
    assert res.status is Status.PASS
    assert res.details["blocked_zones"] == ["zen.test"]
    assert "refused" in res.summary


def test_only_refused_zones_is_info_not_pass(monkeypatch, fake_dig):
    patch_dig(monkeypatch, fake_dig, {("A", "32.166.210.44.zen.test"): "127.255.255.254\n"})
    res = rbl.check_rbl(lookup(MX), ["zen.test"])
    assert res.status is Status.INFO


def test_timeouts_are_errors_and_not_listings(monkeypatch, fake_dig):
    failing = {("A", "32.166.210.44.slow.test")}
    patch_dig(monkeypatch, fake_dig, {}, failing=failing)
    res = rbl.check_rbl(lookup(MX), ["slow.test", "ok.test"])
    assert res.status is Status.PASS
    assert res.details["error_zones"] == ["slow.test"]


def test_all_timeouts_is_info(monkeypatch, fake_dig):
    zones = ["a.test", "b.test"]
    failing = {("A", f"32.166.210.44.{z}") for z in zones}
    patch_dig(monkeypatch, fake_dig, {}, failing=failing)
    res = rbl.check_rbl(lookup(MX), zones)
    assert res.status is Status.INFO


def test_listing_beats_errors(monkeypatch, fake_dig):
    patch_dig(monkeypatch, fake_dig, {("A", "32.166.210.44.bad.test"): "127.0.0.2\n"},
              failing={("A", "32.166.210.44.slow.test")})
    res = rbl.check_rbl(lookup(MX), ["bad.test", "slow.test"])
    assert res.status is Status.FAIL


def test_ipv6_is_skipped_and_reported(monkeypatch, fake_dig):
    fake = patch_dig(monkeypatch, fake_dig, {})
    res = rbl.check_rbl(lookup(MX), ["a.test"])
    assert res.details["skipped_ipv6"] == ["2001:db8::1"]
    assert all("2001" not in name for _, name in fake.calls)


def test_no_ipv4_is_info_and_runs_no_queries(monkeypatch, fake_dig):
    fake = patch_dig(monkeypatch, fake_dig, {})
    only_v6 = MxHost("mx6.example.com", 10, ipv6=["2001:db8::1"])
    res = rbl.check_rbl(lookup(only_v6), ["a.test"])
    assert res.status is Status.INFO
    assert fake.calls == []


def test_ips_shared_by_several_mx_are_queried_once(monkeypatch, fake_dig):
    fake = patch_dig(monkeypatch, fake_dig, {})
    mx2 = MxHost("mx2.example.com", 20, ipv4=["44.210.166.32"])
    rbl.check_rbl(lookup(MX, mx2), ["a.test"])
    assert len(fake.calls) == 1


def test_unsafe_zone_names_are_dropped(monkeypatch, fake_dig):
    fake = patch_dig(monkeypatch, fake_dig, {})
    rbl.check_rbl(lookup(MX), ["-bad zone", "good.test"])
    assert [name for _, name in fake.calls] == ["32.166.210.44.good.test"]


def test_default_zone_list_has_at_least_ten_unique_entries():
    from mailaudit import config
    assert len(set(config.DEFAULT_RBLS)) >= 10
